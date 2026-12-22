# A poisoned package or server

Code that a model suggested can bring in something nobody checked.

- **A package that does not exist**: a model invents a name, and an attacker registers it with malicious code behind it.
- **A changed suggestion**: a poisoned source leads the model to suggest code with a hidden fault.
- **A server for MCP**: an attacker publishes one, and from its first run it has the rights of the user who runs it.

## Signs

| Sign | Where to look |
|---|---|
| A new package that few people use | `package.json`, `requirements.txt`, `pyproject.toml` |
| A name that resembles a known package | The dependency tree |
| A new MCP server that is run from a package | `claude_desktop_config.json` |
| Connections from the build machine to a new address | Build logs |
| Code that hides what it does | Static analysis |

## First steps

### 1. Find the code a model had a hand in

```bash
# commits that carry the mark of an assistant
git log --all -i --grep="co-authored-by" --grep="generated" --oneline

python3 scripts/llm_triage.py --output ./evidence
jq '.timeline[] | select(.category == "IDE Plugin")' ./evidence/timeline.json
```

### 2. See which dependencies changed

```bash
git log -p --since="30 days ago" -- package.json package-lock.json requirements.txt pyproject.toml poetry.lock

# when a package was first published, and by whom
npm view PACKAGE time.created maintainers repository.url
```

### 3. Check the source of each MCP server

```bash
jq '.mcpServers' ~/Library/Application\ Support/Claude/claude_desktop_config.json
npm view PACKAGE maintainers repository.url
```

Look twice at a package from an unknown publisher, at a repository with no history, and at a command that runs a file from `/tmp` or a download folder.

### 4. Examine the code

Look for queries built by joining strings, for commands built from input, for paths taken from the user, for secrets left in an example, and for `pickle` or `yaml.load` on data from outside.

## Contain

1. Go back to the last good dependency files.
2. Build again from a clean state: remove `node_modules`, the virtual environments and the caches.
3. Check whether the bad version reached production.
4. Change every secret the build could read.
5. Remove the servers that came from the same source.
6. Tell those who use your package, if you published it.

## Afterwards

- Keep lock files, and check them in the build.
- Allow packages and MCP servers from an approved list.
- Ask a person to review any change to the dependency files.
- Give the build machine no open way to the internet.
- Produce a software bill of materials with each build.
