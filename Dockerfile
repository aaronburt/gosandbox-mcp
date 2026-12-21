FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gosandbox-mcp .

FROM node:26-trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git iptables procps python3 python3-pip python3-venv tini \
    && rm -rf /var/lib/apt/lists/*
# Commands run as this user. The high number avoids clashing with host users.
RUN useradd --uid 42000 --user-group --no-create-home --home-dir /workspace --shell /bin/bash sandbox \
    && mkdir /workspace
COPY --from=build /gosandbox-mcp /usr/local/bin/gosandbox-mcp
EXPOSE 8080
# tini reaps the background processes that commands leave behind.
ENTRYPOINT ["tini", "--", "gosandbox-mcp"]
