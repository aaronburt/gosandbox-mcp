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

## Secure mode

Secure mode is on by default. Commands run as an ordinary user with no way to
become root, the root filesystem is read-only, and `/workspace` is the only
place they can write. `/tmp` points to `/workspace/.tmp`.

To give agents root instead, add this to `.env` (in lowercase) and run
`docker compose up -d --build` again:

```
SECURE_MODE=false
```

Commands can then use `sudo` without a password. Installing packages also needs
`ALLOW_INTERNET=true`, and installed packages are lost when the container is
recreated.

With `sudo`, an agent can read your API keys and change the server. Treat the
whole container as the agent's, and use keys that you use nowhere else.

## Settings

| Variable | Meaning |
| --- | --- |
| `API_KEYS` | Accepted bearer keys, separated by commas. Required. |
| `ALLOW_INTERNET` | `true` lets commands reach the network. Default `false`, which still allows `localhost`. |
| `SECURE_MODE` | `false` gives commands `sudo`. Default `true`. |
| `PORT` | Port inside the container. Default `8080`. |

## Hosting elsewhere

The container needs to start as root with a persistent disk at `/workspace`.
Put HTTPS in front of it.

In secure mode, give it the `SETUID`, `SETGID`, `CHOWN` and `NET_ADMIN`
capabilities, turn no-new-privileges on and mount the root filesystem read-only.
`CHOWN` and `NET_ADMIN` are only used at startup: the server drops them before
it accepts a request. If the root filesystem is writable, the server logs a
warning and relies on file permissions.

With `SECURE_MODE=false`, give it Docker's default capabilities and
`NET_ADMIN`, and leave no-new-privileges off.

If your host will not grant `NET_ADMIN`, the server only starts with
`ALLOW_INTERNET=true`.

## Limits

- The container is only as strong as the Linux kernel under it.
- A command can fill the disk.
- In secure mode, temporary files stay in `/workspace/.tmp` until deleted.
- With `sudo`, `ALLOW_INTERNET=false` stops ordinary and `sudo` commands, but an
  agent that sets out to get around it can.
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

Add `SANDBOX_SUDO=1` if it runs with `SECURE_MODE=false`, and
`SANDBOX_ALLOWS_INTERNET=1` if it runs with `ALLOW_INTERNET=true`.
