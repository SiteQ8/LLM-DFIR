# What language model tools leave on a machine

The places the triage script looks in, and how to read what is there. Each tool is named by the folder or the file it leaves. `~` is the home folder of the user, and on Windows the variables are written as Windows writes them.

Work on a copy. An SQLite file is opened with `sqlite3 -readonly`, and a `.pkl` file is not opened with pickle at all, because it can run code.

## 1. MCP clients and servers

MCP is the Model Context Protocol, by which a model is given the tools of a server.

### The settings of the client

| System | Path |
|---|---|
| Windows | `%APPDATA%\*\*_desktop_config.json` |
| macOS | `~/Library/Application Support/*/*_desktop_config.json` |
| Linux | `~/.config/*/*_desktop_config.json` |

A star stands for any name, because each client writes in a folder of its own. Editors write `mcp.json` in a hidden folder instead, as Cursor does in `~/.cursor/mcp.json`.

**Collect it first.** It lists the servers an agent could use and what each one could reach:

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-filesystem", "/Users/dev/Documents"]
    },
    "git": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-github"],
      "env": {"GITHUB_TOKEN": "a token written in the file"}
    }
  }
}
```

Look twice at:

- a server that was given a whole home folder, `/` or `/etc`
- a token written in the file
- a program that runs from `/tmp` or a download folder
- a server that can run shell commands

### mcp-server-*.log

| System | Path |
|---|---|
| Windows | `%APPDATA%\*\logs\mcp-server-*.log` |
| macOS | `~/Library/Logs/*/mcp-server-*.log` |
| Linux | `~/.config/*/logs/mcp-server-*.log` |

One log for each server, with the messages between it and the client. A line with `"method":"tools/call"` is one action the agent asked for:

```bash
grep -h '"method":"tools/call"' mcp-server-*.log | grep -o '"name":"[^"]*"' | sort | uniq -c
```

## 2. Assistants in an editor

### The folder of a coding agent

An agent that works in the terminal keeps its conversations in a hidden folder of its own.

| System | Path |
|---|---|
| Windows | `%USERPROFILE%\.*\projects`, `%USERPROFILE%\.*\sessions` and `%USERPROFILE%\.*\history.jsonl` |
| macOS and Linux | `~/.*/projects`, `~/.*/sessions` and `~/.*/history.jsonl` |

Codex writes them in `~/.codex/sessions`, in folders named after the date. Others write one folder for each project, and there `projects/*/*.jsonl` holds the conversations, one JSON object on each line. A part of type `tool_use` is something the agent did, so these files show in order what it read, what it changed and which commands it ran:

```bash
jq -c '.message.content[]? | select(.type=="tool_use") | {name, input}' FILE.jsonl
```

### github.copilot

| System | Path |
|---|---|
| Windows | `%APPDATA%\Code\User\globalStorage\github.copilot` and `github.copilot-chat`, `%LOCALAPPDATA%\github-copilot` |
| macOS | `~/Library/Application Support/Code/User/globalStorage/github.copilot` and `github.copilot-chat`, `~/.config/github-copilot` |
| Linux | `~/.config/Code/User/globalStorage/github.copilot` and `github.copilot-chat`, `~/.config/github-copilot` |

Suggestions, conversations and the parts of files that were sent to the model. `hosts.json` names the account. `state.vscdb` is an SQLite database:

```sql
SELECT key, value FROM ItemTable WHERE key LIKE '%copilot%';
```

### Cursor

| System | Path |
|---|---|
| Windows | `%APPDATA%\Cursor\User\globalStorage`, `workspaceStorage` and `%APPDATA%\Cursor\logs` |
| macOS | `~/Library/Application Support/Cursor/User/globalStorage`, `workspaceStorage` and `~/Library/Application Support/Cursor/logs` |
| Linux | `~/.config/Cursor/User/globalStorage`, `workspaceStorage` and `~/.config/Cursor/logs` |

One `state.vscdb` for each project folder, in SQLite. The conversations are under keys that begin with `composer`.

### .codeium and Windsurf

| System | Path |
|---|---|
| Windows | `%USERPROFILE%\.codeium`, `%APPDATA%\Windsurf` |
| macOS | `~/.codeium`, `~/Library/Application Support/Windsurf` |
| Linux | `~/.codeium`, `~/.config/Windsurf` |

Completions and the list of indexed projects. The `language_server*.log` files are plain text.

## 3. Browsers

### Chrome

| System | Path |
|---|---|
| Windows | `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Local Storage\leveldb` and `IndexedDB` |
| macOS | `~/Library/Application Support/Google/Chrome/Default/Local Storage/leveldb` and `IndexedDB` |
| Linux | `~/.config/google-chrome/Default/Local Storage/leveldb` and `IndexedDB` |

Stored sessions of the chat sites the user visited, with parts of conversations and at times a sign-in token. The format is LevelDB, and `ccl_chromium_reader` reads it.

### Firefox

`storage/default` inside the profile has one folder for each site, named after its address, with SQLite files in it.

## 4. API clients

| Folder | Windows | macOS | Linux |
|---|---|---|---|
| `.openai` | `%USERPROFILE%\.openai`, `%USERPROFILE%\.cache\openai` | `~/.openai`, `~/Library/Caches/openai` | `~/.openai`, `~/.cache/openai` |
| `.gemini` | `%USERPROFILE%\.gemini` | `~/.gemini` | `~/.gemini` |

Keys, and at times stored requests and answers. `.gemini` holds the conversations as well, in `tmp/*/chats`. The key itself is more often in an environment variable, in an `.env` file or in the shell history, so look there as well.

## 5. Vector databases and model caches

| Folder | Path | What it holds |
|---|---|---|
| `.chroma` | `~/.chroma`, `~/chroma`, `/var/lib/chroma` | The text of the documents that were indexed |
| `faiss` | `~/.cache/faiss`, `/tmp/faiss*` | A binary index, often with a `.pkl` file beside it that holds the text |
| `huggingface` | `~/.cache/huggingface` | The models that were downloaded, in folders named `models--PUBLISHER--MODEL`, and an access token in the file `token` |

The documents in `chroma.sqlite3`:

```sql
SELECT string_value FROM embedding_metadata WHERE key = 'chroma:document';
```

A vector database in the cloud leaves only its key, in an `.env` file or in the settings of the project.

## 6. Agent frameworks and local models

| Folder | Path | What it holds |
|---|---|---|
| `langchain` | `~/.cache/langchain`, `/tmp/langchain*` | Requests and answers. If the cache is SQLite: `SELECT * FROM full_llm_cache` |
| `.ollama` | `~/.ollama`, `/usr/share/ollama`, `%LOCALAPPDATA%\Ollama` | `history` holds what was typed at its prompt, and `logs/server.log` the time of each request |

A model that runs on the machine leaves no trace in a network record, so this folder is often the only one.

## 7. Shell history

`~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history`, and for PowerShell `ConsoleHost_history.txt`.

Look for `API_KEY=`, for `npx` with an MCP server, and for `curl` to a model service.

## 8. Put it in order

These times answer most of the first questions:

1. The settings of the MCP client: when a server was added.
2. The first and last line of each server log: when the agent was active.
3. The conversation file: when the agent last acted.
4. The database of the editor: when the assistant was last used.
5. The vector database: when documents were last indexed.
6. The shell history: what the user ran by hand.

A case often runs like this: a server from an unknown source is added to the settings, its log shows it listing files, a request to a model service follows, and then a commit appears in the repository.

## 9. What to log beforehand

An ordinary endpoint or log product shows the connection, but not the messages of an MCP server, the body of a request to a model or the queries to a vector database. Start keeping these before an incident:

1. Connections to `api.openai.com`, `*.openai.azure.com`, `generativelanguage.googleapis.com`, `api.mistral.ai`, `api.cohere.ai` and every other model service your staff use
2. Connections to model hosts such as `huggingface.co`, `replicate.com` and `together.ai`
3. The same names in the DNS records
4. Processes named `codex`, `cursor`, `gemini`, `ollama`, `copilot` or `windsurf`, and `node` when it runs an MCP server
5. Command lines with `--api-key`, `API_KEY=` or `@modelcontextprotocol`
6. Changes to the settings of an MCP client
7. New `.codex`, `.cursor`, `.codeium`, `.gemini` and `.ollama` folders

## Further reading

- MITRE ATLAS: https://atlas.mitre.org/
- OWASP Top 10 for LLM Applications: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- The MCP specification: https://modelcontextprotocol.io/specification
