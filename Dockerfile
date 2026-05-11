ARG DEFAULT_PERSONA=architect
ARG DEFAULT_TRANSPORT=sse
ARG DEFAULT_HOST=0.0.0.0
ARG DEFAULT_PORT=8000
ARG DEFAULT_PATH=/sse
ARG DEFAULT_DATA_DIR=/data/research

FROM golang:1.24-bookworm AS go-tools

RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

FROM python:3.11-slim-bookworm AS runtime-base

ARG DEFAULT_PERSONA
ARG DEFAULT_TRANSPORT
ARG DEFAULT_HOST
ARG DEFAULT_PORT
ARG DEFAULT_PATH
ARG DEFAULT_DATA_DIR

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GOROOT=/usr/local/go \
    GOPATH=/go \
    PATH="/usr/local/go/bin:/go/bin:${PATH}" \
    LAB_PERSONA=${DEFAULT_PERSONA} \
    MCP_TRANSPORT=${DEFAULT_TRANSPORT} \
    MCP_HOST=${DEFAULT_HOST} \
    MCP_PORT=${DEFAULT_PORT} \
    MCP_PATH=${DEFAULT_PATH} \
    LAB_DATA_DIR=${DEFAULT_DATA_DIR}

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dnsutils \
        docker.io \
        git \
        iproute2 \
        iputils-ping \
        masscan \
        nmap \
        tini \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-tools /usr/local/go /usr/local/go
COPY --from=go-tools /go/bin/naabu /usr/local/bin/naabu

RUN ln -sf /usr/local/go/bin/go /usr/local/bin/go \
    && ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

FROM runtime-base AS test

COPY tests ./tests

RUN pip install --no-cache-dir ".[dev]"

CMD ["python", "-m", "pytest", "-q"]

FROM runtime-base AS runtime

LABEL org.opencontainers.image.source="https://github.com/sparksbenjamin/unified-mcp" \
      org.opencontainers.image.description="Persona-filtered MCP dispatcher for lab tooling." \
      io.unified-mcp.persona="${LAB_PERSONA}"

EXPOSE 8000

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["unified-mcp"]
