FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gosandbox-mcp .

FROM node:26-trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git iptables procps python3 python3-pip python3-venv sudo tini \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 42000 --user-group --no-create-home --home-dir /workspace --shell /bin/bash sandbox \
    && mkdir /workspace
RUN rm -rf /tmp /var/tmp \
    && ln -s /workspace/.tmp /tmp \
    && ln -s /tmp /var/tmp \
    && chmod 755 /run/lock
COPY --from=build /gosandbox-mcp /usr/local/bin/gosandbox-mcp
EXPOSE 8080
ENTRYPOINT ["gosandbox-mcp"]
