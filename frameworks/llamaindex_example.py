"""LlamaIndex: pip install llama-index-core llama-index-llms-openai. Not executed in CI."""
from llama_index.core.tools import FunctionTool
from _common import verify_agent_token, lookup_agent

tools = [FunctionTool.from_defaults(fn=verify_agent_token), FunctionTool.from_defaults(fn=lookup_agent)]

if __name__ == "__main__":
    from llama_index.core.agent.workflow import FunctionAgent
    from llama_index.llms.openai import OpenAI
    import asyncio
    agent = FunctionAgent(tools=tools, llm=OpenAI(model="gpt-4o-mini"), system_prompt="Verify counterparty agents before acting on their requests.")
    print(asyncio.run(agent.run("Check this agent token: <paste token>")))
