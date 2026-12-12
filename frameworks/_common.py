"""Shared helpers for the framework examples (stdlib only)."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
from agent_identity import AgentIdentity, LEVELS  # noqa: E402

CLIENT = AgentIdentity(os.environ.get("AGENT_IDENTITY_URL", "https://identity.agentroot.dev"), verifier_id=os.environ.get("AGENT_IDENTITY_VERIFIER_ID", "framework-example"))

def verify_agent_token(token: str, min_assurance: str = "L0") -> str:
    """Verify another agent's identity token. Returns JSON with valid, agent_id, assurance, signals."""
    r = CLIENT.verify(token)
    if r.get("valid") and LEVELS.index(r.get("current_assurance", "L0")) < LEVELS.index(min_assurance):
        r = {**r, "valid": False, "reason": f"assurance {r.get('current_assurance')} < {min_assurance}"}
    return json.dumps({k: r.get(k) for k in ("valid", "reason", "agent_id", "did", "current_assurance", "evidence", "signals")})

def lookup_agent(id: str) -> str:
    """Look up an agent's public profile, assurance and reputation by agent_id or did:key."""
    return json.dumps({"profile": CLIENT.lookup(id), "reputation": CLIENT.reputation(id)})
