# gosandbox-mcp

An MCP server that gives AI agents a sandbox to run commands and edit files in.
The sandbox is the Docker container it runs in.

> Built with AI. Designed and reviewed by a human.

## Run it

Put a key of at least 32 characters in a file called `.env`
(`openssl rand -hex 32` makes one):

```
API_KEYS=your-key-here
```

Then start the server:

```
docker compose up -d --build
```

It listens on `http://127.0.0.1:8080/mcp` (Streamable HTTP). For Claude Code:

```
claude mcp add --transport http sandbox http://127.0.0.1:8080/mcp --header "Authorization: Bearer your-key-here"
```

## Tools

| Tool | What it does |
| --- | --- |
| `run_command` | Runs a bash command |
| `read_file` | Reads a file, or some of its lines |
| `write_file` | Creates or replaces a file |
| `edit_file` | Replaces one piece of text in a file |

Files live in `/workspace`, which is kept on a volume. Every key shares it.

## Settings

| Variable | Meaning |
| --- | --- |
| `API_KEYS` | Accepted bearer keys, separated by commas. Required. |
| `ALLOW_INTERNET` | `true` lets commands reach the network. Default `false`, which still allows `localhost`. |
| `PORT` | Port inside the container. Default `8080`. |

## Hosting elsewhere

The container needs to start as root with the `SETUID`, `SETGID`, `CHOWN` and
`NET_ADMIN` capabilities, and a persistent disk at `/workspace`. `CHOWN` and
`NET_ADMIN` are only used at startup: the server drops them before it accepts a
request. Put HTTPS in front of it. If your host will not grant `NET_ADMIN`, the server
only starts with `ALLOW_INTERNET=true`.

## Limits

- The container is only as strong as the Linux kernel under it.
- A command can fill the disk.
- A background process runs until it ends or the container restarts.
- A runaway command can use up the process limit until the container restarts.
- With internet on, commands can also reach your local network.
- If a client on a protocol older than `2026-07-28` disconnects, its command
  runs on until it times out.

## Tests

```
go test ./...
```

To attack a running container:

```
SANDBOX_URL=http://127.0.0.1:8080/mcp SANDBOX_KEY=your-key-here go test -run TestContainer -v .
```
