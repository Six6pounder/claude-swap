FROM docker.io/library/node:22-bookworm-slim AS cli
RUN npm install -g @anthropic-ai/claude-code@2.1.355 --no-audit --no-fund
FROM docker.io/library/python:3.12-slim-bookworm
COPY --from=cli /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /usr/local/bin/claude
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 1000 agent
USER agent
ENV HOME=/home/agent
WORKDIR /workspace
RUN claude --version
