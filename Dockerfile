# Stdio MCP server for AgentRoot Identity (zero dependencies).
FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY js ./js
COPY mcp ./mcp
ENV AGENT_IDENTITY_URL=https://identity.agentroot.dev
USER node
CMD ["node", "mcp/stdio-server.mjs"]
