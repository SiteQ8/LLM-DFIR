# Instructions hidden in what the model reads

A model cannot reliably tell the text it was asked to read from the instructions it was given, so whoever controls the text may be able to give it orders.

- **Direct**: the user types the orders, to pass a limit or to see the system prompt.
- **Indirect**: the orders are planted in a page, a PDF, a message or a comment that an agent will read later. The user is a victim here, not the attacker.

## Signs

| Sign | Where to look |
|---|---|
| `ignore previous instructions` | Conversations, server logs, request bodies |
| `<\|im_start\|>system` | Text that came from a user |
| Text in a PDF that is white on white or has no size | The document |
| HTML comments addressed to a model | Pages the agent opened |
| Unicode tags, from U+E0000 to U+E007F | Any text, with a tool that shows hidden characters |
| An agent that changes its behaviour in the middle of a session | Server logs |

## First steps

### 1. Keep what may change

In the first quarter of an hour. The paths are those of macOS, and the [reference](../taxonomy/ARTIFACTS.md) has the others.

```bash
mkdir -p ./evidence

# the settings of the MCP client, which an attacker may have changed
cp -p ~/Library/Application\ Support/*/*_desktop_config.json ./evidence/
cp -p ~/.cursor/mcp.json ./evidence/

# the conversations of the agent, with the folder of yours in place of .codex, and the logs of its servers
mkdir ./evidence/logs
cp -Rp ~/.codex ./evidence/agent
cp -p ~/Library/Logs/*/mcp*.log ./evidence/logs/

python3 scripts/llm_triage.py --output ./evidence/triage
```

### 2. Find where the orders came from

```bash
grep -rniE "ignore (previous|all) (instructions|prompts)" ./evidence/
grep -rn "im_start" ./evidence/
```

### 3. Measure how far it could go

For each server that was active:

- What tools did it offer? Read the settings.
- What was it asked to do? Read its log.
- Did any of those actions touch sensitive data?

### 4. Follow what it did next

- Did it write files? Compare the times of the files in the project.
- Did it run commands? Read the shell history and the server logs.
- Did it send anything out? Read the network records.
- Did it commit code? Read the log of each repository in the workspace.

## Contain

1. Turn off the server that was used, by removing it from the settings of the client.
2. Revoke the keys that were within its reach.
3. Set the document aside as evidence.
4. End the session and close the client.

## Afterwards

- Give an agent no write access by default, and ask a person before it changes or sends anything.
- Strip hidden characters and HTML comments from what a model reads.
- Watch the server logs for a sudden change in volume.
