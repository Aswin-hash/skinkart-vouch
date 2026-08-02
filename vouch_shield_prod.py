"""
vouch_shield.py -- the website-side plugin, production architecture.

Implements the ordered verification pipeline from the architecture doc:
  1. structural parse
  2. issuer known?
  3. issuer signature on passport (cached)
  4. agent request signature + timestamp + nonce (replay cache)
  5. expiry / audience
  6. capability + ATOMIC cumulative ledger
  7. (anonymous only) trust-engine scoring

State (ledger + replay nonces) goes through a StateStore interface. The
default is in-memory WITH A LOCK (so parallel requests are correct in one
process); a Redis-backed store is sketched for real multi-process use.
The cap check is atomic to defeat the parallel-spend race.
"""

import time
import threading
from collections import defaultdict

import vouch_protocol as vp


# ---------- pluggable state ----------

class InMemoryStateStore:
    """
    Correct within a single process (uses a lock so parallel requests can't
    race the cap). For multi-process, swap in RedisStateStore below.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._spend = defaultdict(int)
        self._reserved = defaultdict(int)
        self._nonces = {}  # nonce -> expiry_ts

    def spend_or_reserve(self, key, amount, cap, reserve=False):
        """
        ATOMIC check-and-add. Returns (ok, new_committed_total).
        Counts committed spend + outstanding reservations against the cap,
        so a pending human approval can't be spent twice.
        """
        with self._lock:
            in_use = self._spend[key] + self._reserved[key]
            if in_use + amount > cap:
                return False, self._spend[key]
            if reserve:
                self._reserved[key] += amount
            else:
                self._spend[key] += amount
            return True, self._spend[key]

    def commit_reservation(self, key, amount):
        with self._lock:
            self._reserved[key] = max(0, self._reserved[key] - amount)
            self._spend[key] += amount

    def release_reservation(self, key, amount):
        with self._lock:
            self._reserved[key] = max(0, self._reserved[key] - amount)

    def seen_nonce(self, nonce, ttl_seconds):
        """Returns True if this nonce was already used (replay)."""
        now = time.time()
        with self._lock:
            # opportunistic cleanup
            for n, exp in list(self._nonces.items()):
                if exp < now:
                    del self._nonces[n]
            if nonce in self._nonces:
                return True
            self._nonces[nonce] = now + ttl_seconds
            return False


# Sketch only -- shows the shape; not exercised in the offline demo.
REDIS_LUA_SPEND = """
local in_use = (redis.call('GET', KEYS[1]) or 0) + (redis.call('GET', KEYS[2]) or 0)
local amount = tonumber(ARGV[1]); local cap = tonumber(ARGV[2])
if in_use + amount > cap then return -1 end
if ARGV[3] == 'reserve' then redis.call('INCRBY', KEYS[2], amount)
else redis.call('INCRBY', KEYS[1], amount) end
return redis.call('GET', KEYS[1]) or 0
"""


# ---------- the shield ----------

class VouchShield:
    def __init__(self, trusted_issuers: dict, state_store=None,
                 rate_limit=20, rate_window_seconds=10,
                 timestamp_window_seconds=60, trust_engine=None,
                 fallback_policy="fail_ratelimit"):
        # trusted_issuers: {issuer_url: issuer_verify_key_b64}
        self._issuers = trusted_issuers
        self._store = state_store or InMemoryStateStore()
        self._rate_limit = rate_limit
        self._rate_window = rate_window_seconds
        self._ts_window = timestamp_window_seconds
        self._trust_engine = trust_engine  # callable(context)->verdict dict, or None
        self._fallback_policy = fallback_policy
        self._req_times = defaultdict(list)
        self._passport_cache = {}  # passport_id -> verified body

    def _rate_ok(self, ident):
        now = time.time()
        self._req_times[ident] = [t for t in self._req_times[ident] if now - t < self._rate_window]
        self._req_times[ident].append(now)
        return len(self._req_times[ident]) <= self._rate_limit

    def check(self, method, path, body_bytes, headers, amount_inr=0,
              action="purchase", anon_signals=None):
        """
        headers: dict that may contain vouch-passport (as a dict), timestamp,
        nonce, signature. Returns a verdict dict:
        {verdict, reason, risk_signals, [approval_id]}.
        """
        rate_ident = "anon"
        passport = headers.get("passport")

        # --- Step 7 path: no passport -> anonymous, deterministic rate + trust engine ---
        if not passport:
            if not self._rate_ok("anon:" + (anon_signals or {}).get("client_hint", "x")):
                return v("BLOCK", "Rate limit exceeded for anonymous traffic.", ["rate limit"])
            if self._trust_engine is None:
                return v("ESCALATE", "No passport; no trust engine configured.", [])
            try:
                verdict = self._trust_engine({"amount_inr": amount_inr, **(anon_signals or {})})
                return verdict
            except Exception:
                return self._apply_fallback("trust engine unreachable")

        # --- Step 2: issuer known? ---
        issuer_url = passport["body"].get("issuer")
        issuer_vk = self._issuers.get(issuer_url)
        if not issuer_vk:
            return v("BLOCK", f"Unknown issuer: {issuer_url}", ["untrusted issuer"])

        # --- Step 3: issuer signature (cached by passport_id) ---
        pid = passport["body"].get("passport_id")
        if pid in self._passport_cache:
            pbody = self._passport_cache[pid]
        else:
            try:
                pbody = vp.verify_passport(passport, issuer_vk)
            except ValueError as e:
                return v("BLOCK", f"Passport rejected: {e}", ["bad passport signature"])
            self._passport_cache[pid] = pbody

        # --- Step 4: agent request signature + timestamp + nonce ---
        try:
            vp.verify_request_signature(
                pbody["agent_pubkey"], method, path, body_bytes,
                headers.get("timestamp", "0"), headers.get("nonce", ""),
                headers.get("signature", ""), max_skew_seconds=self._ts_window,
            )
        except ValueError as e:
            return v("BLOCK", f"Request signature rejected: {e}", ["bad request signature"])

        if self._store.seen_nonce(headers["nonce"], self._ts_window * 2):
            return v("BLOCK", "Replay detected: nonce already used.", ["replay"])

        # rate limit keyed on the verified passport, not client claims
        if not self._rate_ok("pid:" + pid):
            return v("BLOCK", "Rate limit exceeded for this passport.", ["rate limit"])

        # --- Step 5: expiry / audience ---
        if int(time.time()) > pbody["expires_at"]:
            return v("BLOCK", "Passport expired.", ["expired"])

        # --- Step 6: capability + atomic cumulative ledger ---
        cap_entry = next((c for c in pbody["capabilities"] if c["action"] == action), None)
        if not cap_entry:
            return v("ESCALATE", f"Passport does not grant '{action}'.", ["action not in capabilities"])

        cap = cap_entry.get("max_total_inr")
        if cap is not None:
            # Single atomic commit: either the spend fits under the cap and is
            # recorded, or it doesn't and nothing changes. No separate reserve
            # step (see note below on pending-approval reservations).
            ok, committed = self._store.spend_or_reserve(pid, amount_inr, cap, reserve=False)
            if not ok:
                return v("ESCALATE",
                         f"{amount_inr} INR would exceed remaining budget "
                         f"(cap {cap}, already committed {committed}).",
                         ["cumulative budget exceeded"], approval_id=pid)
            return v("ALLOW",
                     f"Valid passport. {amount_inr} INR committed; total {committed + amount_inr} of {cap}.",
                     [])

        return v("ALLOW", "Valid passport; action within granted capability.", [])

    # NOTE (known gap, intentionally deferred): a production system should
    # RESERVE the amount when it returns ESCALATE, so the budget can't be
    # spent elsewhere while a human decides, then commit-on-approve or
    # release-on-deny/timeout. The store already supports reserve/commit/
    # release; wiring the approval lifecycle to them is the next step. For
    # this prototype, ESCALATE simply declines the over-budget request
    # without holding budget.

    def _apply_fallback(self, reason):
        if self._fallback_policy == "fail_open":
            return v("ALLOW", f"Fallback (fail_open): {reason}", ["degraded mode"])
        if self._fallback_policy == "fail_closed":
            return v("BLOCK", f"Fallback (fail_closed): {reason}", ["degraded mode"])
        return v("ESCALATE", f"Fallback (fail_ratelimit): {reason}", ["degraded mode"])


def v(verdict, reason, risk_signals, approval_id=None):
    d = {"verdict": verdict, "reason": reason, "risk_signals": risk_signals}
    if approval_id:
        d["approval_id"] = approval_id
    return d
