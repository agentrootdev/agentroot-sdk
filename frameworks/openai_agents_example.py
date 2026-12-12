"""OpenAI Agents SDK: pip install openai-agents. Not executed in CI.
Alternative: point the SDK's MCP support at the hosted endpoint (POST <base>/mcp) or the stdio wrapper (../mcp/stdio-server.mjs)."""
from agents import Agent, Runner, function_tool
from _common import verify_agent_token as _verify, lookup_agent as _lookup

@function_tool
def verify_agent_token(token: str, min_assurance: str = "L0") -> str:
    """Verify another AI agent's identity token before trusting it."""
    return _verify(token, min_assurance)

@function_tool
def lookup_agent(id: str) -> str:
    """Look up an AI agent's public profile and reputation."""
    return _lookup(id)

if __name__ == "__main__":
    agent = Agent(name="Gatekeeper", instructions="Verify counterparties with verify_agent_token before acting.", tools=[verify_agent_token, lookup_agent])
    print(Runner.run_sync(agent, "Is this agent token valid at L1? <paste token>").final_output)
