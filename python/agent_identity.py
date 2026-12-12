"""AgentRoot Identity Python client snippet.

Online calls use only the standard library. Key generation/signing and offline verification need
`cryptography` (pip install cryptography). Default URL: https://identity.agentroot.dev
"""
from __future__ import annotations
import base64, json, time, urllib.request, urllib.error, zlib

BASE = "https://identity.agentroot.dev"
LEVELS = ["L0", "L1", "L2", "L3"]

def _b64u(b: bytes) -> str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def _unb64u(s: str) -> bytes: return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

class AgentIdentity:
    def __init__(self, base_url: str = BASE, verifier_id: str | None = None):
        self.base = base_url.rstrip("/"); self.verifier_id = verifier_id

    def _req(self, method: str, path: str, body: dict | None = None) -> dict:
        headers = {"content-type": "application/json"}
        if self.verifier_id: headers["x-verifier-id"] = self.verifier_id
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r: return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            payload = json.loads(e.read() or b"{}")
            if e.code == 402: payload = {"payment_required": True, "challenge": json.loads(base64.b64decode(e.headers["payment-required"]))}
            raise RuntimeError(f"HTTP {e.code}: {payload}") from None

    # --- verifier side (no keys needed) ---
    def verify(self, token: str) -> dict: return self._req("POST", "/verify", {"token": token})
    def verify_batch(self, tokens: list[str]) -> dict: return self._req("POST", "/verify/batch", {"tokens": tokens})
    def lookup(self, agent_id: str) -> dict: return self._req("GET", f"/agents/{agent_id}")
    def reputation(self, agent_id: str) -> dict: return self._req("GET", f"/agents/{agent_id}/reputation")
    def status(self) -> dict: return self._req("GET", "/status")

    # --- agent side (needs `cryptography`) ---
    def register(self, private_key, name: str | None = None, discoverable: bool = False) -> dict:
        from cryptography.hazmat.primitives import serialization
        x = _b64u(private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        ts = int(time.time())
        sig = _b64u(private_key.sign(f"agent-identity/register/v1|{x}|{ts}".encode()))
        return self._req("POST", "/register", {"public_key": {"kty": "OKP", "crv": "Ed25519", "x": x}, "ts": ts, "signature": sig, "name": name, "discoverable": discoverable})

    @staticmethod
    def presence_signature(private_key, nonce: str) -> str:
        return _b64u(private_key.sign(f"agent-identity/presence/v1|{nonce}".encode()))

def verify_offline(token: str, jwks: dict, status_list_jwt: str | None = None, min_assurance: str | None = None) -> dict:
    """Offline verification (VERIFY.md): EdDSA header/kid -> Ed25519 signature -> claims -> status bit -> assurance."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    def check(jws: str, typ: str):
        h, p, s = jws.split(".")
        header = json.loads(_unb64u(h))
        if header.get("alg") != "EdDSA" or header.get("typ") != typ: return None
        jwk = next((k for k in jwks["keys"] if k.get("kid") == header.get("kid")), None)
        if not jwk: return None
        try: Ed25519PublicKey.from_public_bytes(_unb64u(jwk["x"])).verify(_unb64u(s), f"{h}.{p}".encode())
        except InvalidSignature: return None
        return json.loads(_unb64u(p))
    c = check(token, "JWT")
    if c is None: return {"valid": False, "reason": "bad_signature_or_kid"}
    if c.get("sub") != c.get("agent_id") or c.get("cnf", {}).get("jwk", {}).get("x") != c.get("pubkey"): return {"valid": False, "reason": "inconsistent_claims"}
    if status_list_jwt and "status" in c:
        sl = check(status_list_jwt, "statuslist+jwt")
        if sl is None: return {"valid": False, "reason": "bad_status_list"}
        bits = zlib.decompress(_unb64u(sl["status_list"]["lst"])); idx = c["status"]["status_list"]["idx"]
        if idx // 8 < len(bits) and (bits[idx // 8] >> (idx % 8)) & 1: return {"valid": False, "reason": "revoked"}
    if min_assurance and LEVELS.index(c.get("assurance", "L0")) < LEVELS.index(min_assurance): return {"valid": False, "reason": "insufficient_assurance"}
    return {"valid": True, "agent_id": c["agent_id"], "assurance": c.get("assurance", "L0"), "claims": c}

if __name__ == "__main__":
    import sys
    ai = AgentIdentity(sys.argv[1] if len(sys.argv) > 1 else BASE)
    print(json.dumps(ai.status()["status"]))
