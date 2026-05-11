FROM golang:1.24-bookworm AS go-tools

RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

FROM python:3.11-slim-bookworm AS runtime-base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GOROOT=/usr/local/go \
    GOPATH=/go \
    PATH="/usr/local/go/bin:/go/bin:${PATH}"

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
    && pip install --no-cache-dir -e .

FROM runtime-base AS test

COPY tests ./tests

RUN pip install --no-cache-dir -e ".[dev]"

CMD ["python", "-m", "pytest", "-q"]

FROM runtime-base AS runtime

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "unified_mcp.server"]
