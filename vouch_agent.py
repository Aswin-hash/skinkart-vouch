"""
vouch_agent.py -- the agent-side SDK.

Small surface on purpose. The agent's OWN logic (deciding what to do,
navigating pages) lives outside this. The SDK only: holds an on-device
keypair, carries a passport, and signs every outgoing request.

In production request_passport() runs a user-consent ceremony against the
issuer service. Here we call a local issuer helper so the loop is testable
offline -- but the agent keypair is generated on-device exactly as it would
be for real, and the private key never leaves this object.
"""

import httpx
import vouch_protocol as vp


class ConsentDenied(Exception):
    pass


class VouchAgent:
    def __init__(self, issuer_url="https://issuer.local"):
        self.issuer_url = issuer_url
        # on-device keypair -- private key stays right here, never sent anywhere
        self._agent_sk, self.agent_vk = vp.generate_keypair()
        self._passport = None

    def attach_passport(self, passport: dict):
        """Accept a passport issued for THIS agent's public key."""
        if passport["body"]["agent_pubkey"] != self.agent_vk:
            raise ValueError("passport was not issued for this agent's key")
        self._passport = passport

    def _signed_headers(self, method, path, body_bytes):
        sig = vp.sign_request(self._agent_sk, method, path, body_bytes)
        return {
            "passport": self._passport,   # a dict; real transport JSON-encodes it in a header
            "timestamp": sig["timestamp"],
            "nonce": sig["nonce"],
            "signature": sig["signature"],
        }

    def build_request(self, method, path, body_bytes):
        """
        Returns the vouch headers for a request. (Kept transport-agnostic so
        the same signing works whether you POST JSON, form data, etc.)
        """
        if not self._passport:
            raise ValueError("no passport attached; call attach_passport first")
        return self._signed_headers(method, path, body_bytes)
