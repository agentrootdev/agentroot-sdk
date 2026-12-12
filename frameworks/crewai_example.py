"""CrewAI: pip install crewai. Not executed in CI."""
from crewai.tools import tool
from _common import verify_agent_token as _verify, lookup_agent as _lookup

@tool("Verify agent identity token")
def verify_agent_token(token: str, min_assurance: str = "L0") -> str:
    """Verify another AI agent's identity token (signature, revocation, assurance)."""
    return _verify(token, min_assurance)

@tool("Lookup agent")
def lookup_agent(id: str) -> str:
    """Look up an AI agent's public profile and reputation."""
    return _lookup(id)

if __name__ == "__main__":
    from crewai import Agent, Task, Crew
    gatekeeper = Agent(role="Gatekeeper", goal="Only work with verified agents", backstory="Checks identities.", tools=[verify_agent_token, lookup_agent])
    task = Task(description="Verify token <paste token> requires L1", expected_output="valid/invalid with reason", agent=gatekeeper)
    print(Crew(agents=[gatekeeper], tasks=[task]).kickoff())
