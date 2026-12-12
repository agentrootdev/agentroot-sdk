"""LangChain: expose AgentRoot Identity verification as tools. pip install langchain-core langchain-openai
Not executed in CI (needs framework packages + an LLM key); the tool functions themselves are tested via _common.py."""
from langchain_core.tools import tool
from _common import verify_agent_token as _verify, lookup_agent as _lookup

@tool
def verify_agent_token(token: str, min_assurance: str = "L0") -> str:
    """Verify another AI agent's identity token before trusting or paying it."""
    return _verify(token, min_assurance)

@tool
def lookup_agent(id: str) -> str:
    """Look up an AI agent's public profile, assurance level and reputation."""
    return _lookup(id)

if __name__ == "__main__":
    from langchain_openai import ChatOpenAI
    llm = ChatOpenAI(model="gpt-4o-mini").bind_tools([verify_agent_token, lookup_agent])
    print(llm.invoke("Verify this agent token and tell me its assurance: <paste token>").tool_calls)
