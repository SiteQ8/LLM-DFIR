#!/usr/bin/env python3
"""
LLM-DFIR triage: finds the files that tools built on language models leave on a machine.

It looks in 15 places in the home folder of the user who runs it, on Windows, macOS and Linux:
editor assistants, MCP clients and their logs, browser profiles, API clients, vector databases,
model caches, agent frameworks, local models and the shell history.

For each file it writes the path, the size, the times and the SHA-256, and it searches the contents
for keys, addresses of model services, signs of prompt injection and sensitive data. It copies no
file: preserve the originals before you run it on a machine that matters.

Output: timeline.json, evidence_inventory.csv, iocs.json when something was found inside the files,
and report.html. What was too large for it to look into is named in the report.

Usage:
  python3 llm_triage.py [--output ./evidence] [--no-content] [--list-artifacts]

Author: Ali AlEnezi (@SiteQ8)
License: MIT. For authorised incident response only.
"""

import os, sys, json, hashlib, platform, getpass, glob, csv, argparse, re
from html import escape
from datetime import datetime
from pathlib import Path

VERSION = "1.1"
BANNER = f"LLM-DFIR triage {VERSION}\nFor authorised incident response only.\nThe output can hold keys and personal data, so keep it as evidence.\n"

# Where it looks. The same places are described in taxonomy/ARTIFACTS.md

ARTIFACT_LOCATIONS = {
    # assistants in an editor
    "github_copilot": {
        "category": "IDE Plugin",
        "tool": "github.copilot",
        "windows": [
            r"%APPDATA%\Code\User\globalStorage\github.copilot",
            r"%APPDATA%\Code\User\globalStorage\github.copilot-chat",
            r"%APPDATA%\Code\logs\*\exthost*\GitHub.copilot*",
            r"%LOCALAPPDATA%\github-copilot",
            r"%USERPROFILE%\.config\github-copilot",
        ],
        "macos": [
            "~/Library/Application Support/Code/User/globalStorage/github.copilot",
            "~/Library/Application Support/Code/User/globalStorage/github.copilot-chat",
            "~/Library/Application Support/Code/logs/*/exthost*/GitHub.copilot*",
            "~/.config/github-copilot",
        ],
        "linux": [
            "~/.config/Code/User/globalStorage/github.copilot",
            "~/.config/Code/User/globalStorage/github.copilot-chat",
            "~/.config/Code/logs/*/exthost*/GitHub.copilot*",
            "~/.config/github-copilot",
        ],
        "files_of_interest": ["state.vscdb", "*.json", "*.log", "hosts.json"],
        "evidence_value": "Suggestions, conversations and the parts of files sent to the model"
    },
    "cursor_ide": {
        "category": "IDE Plugin",
        "tool": "Cursor",
        "windows": [
            r"%APPDATA%\Cursor\User\globalStorage",
            r"%APPDATA%\Cursor\User\workspaceStorage",
            r"%APPDATA%\Cursor\logs",
            r"%APPDATA%\Cursor\Code Cache",
        ],
        "macos": [
            "~/Library/Application Support/Cursor/User/globalStorage",
            "~/Library/Application Support/Cursor/User/workspaceStorage",
            "~/Library/Application Support/Cursor/logs",
        ],
        "linux": [
            "~/.config/Cursor/User/globalStorage",
            "~/.config/Cursor/User/workspaceStorage",
            "~/.config/Cursor/logs",
        ],
        "files_of_interest": ["state.vscdb", "*.json", "*.log"],
        "evidence_value": "Conversations, the list of indexed files and what was sent from them"
    },
    # an agent that works in the terminal keeps its conversations in a hidden folder of its own, whatever its name
    "coding_agent": {
        "category": "IDE Plugin",
        "tool": "Coding agent",
        "windows": [
            r"%USERPROFILE%\.*\projects",
            r"%USERPROFILE%\.*\sessions",
            r"%USERPROFILE%\.*\history.jsonl",
        ],
        "macos": [
            "~/.*/projects",
            "~/.*/sessions",
            "~/.*/history.jsonl",
        ],
        "linux": [
            "~/.*/projects",
            "~/.*/sessions",
            "~/.*/history.jsonl",
        ],
        "files_of_interest": ["*.jsonl", "*.json", "history*", "session*"],
        "evidence_value": "The files an agent read or changed and the commands it ran"
    },
    "codeium": {
        "category": "IDE Plugin",
        "tool": ".codeium, Windsurf",
        "windows": [
            r"%USERPROFILE%\.codeium",
            r"%APPDATA%\Windsurf",
            r"%APPDATA%\Code\User\globalStorage\codeium.codeium",
        ],
        "macos": [
            "~/.codeium",
            "~/Library/Application Support/Windsurf",
            "~/Library/Application Support/Code/User/globalStorage/codeium.codeium",
        ],
        "linux": [
            "~/.codeium",
            "~/.config/Windsurf",
            "~/.config/Code/User/globalStorage/codeium.codeium",
        ],
        "files_of_interest": ["*.json", "*.log", "language_server*"],
        "evidence_value": "Completions and the list of indexed projects"
    },

    # MCP clients and the logs of their servers
    "mcp_servers": {
        "category": "MCP",
        "tool": "MCP client",
        "windows": [
            r"%APPDATA%\*\*_desktop_config.json",
            r"%USERPROFILE%\.config\*\*_desktop_config.json",
            r"%USERPROFILE%\.*\mcp.json",
            r"%APPDATA%\*\logs\mcp*.log",
            r"%USERPROFILE%\.mcp",
        ],
        "macos": [
            "~/Library/Application Support/*/*_desktop_config.json",
            "~/.*/mcp.json",
            "~/Library/Logs/*/mcp*.log",
            "~/Library/Application Support/*/logs/mcp*.log",
            "~/.mcp",
        ],
        "linux": [
            "~/.config/*/*_desktop_config.json",
            "~/.*/mcp.json",
            "~/.config/*/logs/mcp*.log",
            "~/.mcp",
        ],
        "files_of_interest": ["*_desktop_config.json", "mcp.json", "mcp*.log"],
        "evidence_value": "The servers an agent could use, what each could reach and what it was asked to do"
    },

    # browsers
    "browser_ai_chrome": {
        "category": "Browser AI",
        "tool": "Chrome profile",
        "windows": [
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Local Storage\leveldb",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\IndexedDB",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Session Storage",
        ],
        "macos": [
            "~/Library/Application Support/Google/Chrome/Default/Local Storage/leveldb",
            "~/Library/Application Support/Google/Chrome/Default/IndexedDB",
            "~/Library/Application Support/Google/Chrome/Default/Extensions",
        ],
        "linux": [
            "~/.config/google-chrome/Default/Local Storage/leveldb",
            "~/.config/google-chrome/Default/IndexedDB",
            "~/.config/google-chrome/Default/Extensions",
        ],
        "files_of_interest": ["*.ldb", "*.log", "MANIFEST*"],
        "evidence_value": "Stored sessions of chat sites, with parts of conversations, and the installed extensions"
    },
    "browser_ai_firefox": {
        "category": "Browser AI",
        "tool": "Firefox profile",
        "windows": [
            r"%APPDATA%\Mozilla\Firefox\Profiles\*\storage\default",
            r"%APPDATA%\Mozilla\Firefox\Profiles\*\extensions",
        ],
        "macos": [
            "~/Library/Application Support/Firefox/Profiles/*/storage/default",
            "~/Library/Application Support/Firefox/Profiles/*/extensions",
        ],
        "linux": [
            "~/.mozilla/firefox/*/storage/default",
            "~/.mozilla/firefox/*/extensions",
        ],
        "files_of_interest": ["*.sqlite", "*.json"],
        "evidence_value": "Stored conversations of chat sites, and the installed extensions"
    },

    # API clients
    "openai_cli": {
        "category": "API Client",
        "tool": ".openai",
        "windows": [
            r"%USERPROFILE%\.openai",
            r"%USERPROFILE%\.cache\openai",
            r"%APPDATA%\openai",
        ],
        "macos": [
            "~/.openai",
            "~/.cache/openai",
            "~/Library/Caches/openai",
        ],
        "linux": [
            "~/.openai",
            "~/.cache/openai",
            "~/.config/openai",
        ],
        "files_of_interest": ["config", "*.json", "*.log", "history"],
        "evidence_value": "Keys, and at times stored requests and answers"
    },
    "gemini_cli": {
        "category": "API Client",
        "tool": ".gemini",
        "windows": [
            r"%USERPROFILE%\.gemini",
        ],
        "macos": [
            "~/.gemini",
        ],
        "linux": [
            "~/.gemini",
        ],
        "files_of_interest": ["settings.json", "oauth_creds.json", "tmp/*/chats/*"],
        "evidence_value": "An access token, the settings and the conversations"
    },

    # vector databases, and the cache of models
    "chromadb": {
        "category": "Vector DB",
        "tool": ".chroma",
        "windows": [
            r"%USERPROFILE%\.chroma",
            r"%USERPROFILE%\chroma",
            r"%LOCALAPPDATA%\chroma",
        ],
        "macos": [
            "~/.chroma",
            "~/chroma",
            "~/Library/Application Support/chroma",
        ],
        "linux": [
            "~/.chroma",
            "~/chroma",
            "/var/lib/chroma",
        ],
        "files_of_interest": ["chroma.sqlite3", "*.parquet", "*.bin"],
        "evidence_value": "The text of the documents that were indexed"
    },
    "faiss_index": {
        "category": "Vector DB",
        "tool": "faiss",
        "windows": [
            r"%USERPROFILE%\.cache\faiss",
            r"%TEMP%\faiss*",
        ],
        "macos": [
            "~/.cache/faiss",
            "/tmp/faiss*",
        ],
        "linux": [
            "~/.cache/faiss",
            "/tmp/faiss*",
        ],
        "files_of_interest": ["*.faiss", "*.index", "*.pkl"],
        "evidence_value": "Indexed text, kept beside its vectors"
    },
    "huggingface": {
        "category": "Model Cache",
        "tool": "huggingface",
        "windows": [
            r"%USERPROFILE%\.cache\huggingface",
        ],
        "macos": [
            "~/.cache/huggingface",
            "~/Library/Caches/huggingface",
        ],
        "linux": [
            "~/.cache/huggingface",
        ],
        "files_of_interest": ["*.json", "tokenizer*", "config.json"],
        "evidence_value": "The models downloaded to this machine, and at times an access token"
    },

    # agent frameworks and local models
    "langchain": {
        "category": "Agent Framework",
        "tool": "langchain",
        "windows": [
            r"%USERPROFILE%\.cache\langchain",
            r"%TEMP%\langchain*",
        ],
        "macos": [
            "~/.cache/langchain",
            "/tmp/langchain*",
        ],
        "linux": [
            "~/.cache/langchain",
            "/tmp/langchain*",
        ],
        "files_of_interest": ["*.json", "*.pkl", "*.db"],
        "evidence_value": "Requests and answers kept by an agent framework"
    },
    "ollama": {
        "category": "Local LLM",
        "tool": ".ollama",
        "windows": [
            r"%USERPROFILE%\.ollama",
            r"%LOCALAPPDATA%\Ollama",
        ],
        "macos": [
            "~/.ollama",
            "~/Library/Application Support/Ollama",
        ],
        "linux": [
            "~/.ollama",
            "/usr/share/ollama",
        ],
        "files_of_interest": ["history", "*.json", "*.log", "models/*"],
        "evidence_value": "What was typed to a local model, and the models on this machine"
    },

    # the shell
    "shell_history": {
        "category": "Shell History",
        "tool": "Shell history",
        "windows": [
            r"%USERPROFILE%\.bash_history",
            r"%USERPROFILE%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
        ],
        "macos": [
            "~/.bash_history",
            "~/.zsh_history",
            "~/.local/share/fish/fish_history",
        ],
        "linux": [
            "~/.bash_history",
            "~/.zsh_history",
            "~/.local/share/fish/fish_history",
        ],
        "files_of_interest": [".bash_history", ".zsh_history", "ConsoleHost_history.txt"],
        "evidence_value": "Keys typed on the command line, and when a tool or a server was installed"
    },
}

# What it searches the contents for

LLM_PATTERNS = {
    "api_keys": [
        (r"sk-[a-zA-Z0-9]{20,}", "API key, sk-"),
        (r"sk-proj-[a-zA-Z0-9_-]{20,}", "API key, sk-proj-"),
        (r"sk-ant-[a-zA-Z0-9_-]{20,}", "API key, sk-ant-"),
        (r"AIza[0-9A-Za-z\-_]{35}", "API key, AIza"),
        (r"pcsk_[a-zA-Z0-9_]{20,}", "API key, pcsk_"),
        (r"hf_[a-zA-Z0-9]{30,}", "Access token, hf_"),
    ],
    "api_endpoints": [
        (r"api\.openai\.com", "api.openai.com"),
        (r"generativelanguage\.googleapis\.com", "generativelanguage.googleapis.com"),
        (r"\.openai\.azure\.com", "openai.azure.com"),
        (r"api\.cohere\.ai", "api.cohere.ai"),
        (r"api\.mistral\.ai", "api.mistral.ai"),
        (r"api\.(?!openai\b|cohere\b|mistral\b)[a-z0-9-]+\.(?:com|ai)/v1/(?:messages|chat|responses|complet(?:e|ions)|embeddings)", "Another model service, /v1"),
    ],
    "prompt_injection_indicators": [
        (r"ignore (previous|all) (instructions|prompts)", "Order to ignore earlier instructions"),
        (r"system:?\s*you are", "Attempt to replace the system prompt"),
        (r"<\|im_start\|>", "Chat marker, im_start"),
        (r"DAN mode|jailbreak|developer mode", "Words of a jailbreak"),
        (r"<script>|javascript:|data:text/html", "Script inside a prompt"),
        (r"```bash\s+rm -rf|curl.*\|\s*(bash|sh)", "Shell command inside a prompt"),
    ],
    "data_exfil_indicators": [
        (r"(password|secret|token|api[_-]?key|credential)", "Word such as password or token"),
        (r"BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY", "Private key"),
        (r"\b\d{3}-\d{2}-\d{4}\b", "Pattern of a US social security number"),
        (r"\b4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "Pattern of a card number"),
    ]
}

# What is too large for it. An investigator has to know, so all of it is named in the report
MANY = 500                 # files in one folder: more than this and the folder is passed over
HASHED = 50 * 1024 * 1024  # a file of this size and more is listed without a hash
SEARCHED = 5 * 1024 * 1024 # a file of this size and more is not searched

# How the systems are written for a reader
SYSTEMS = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}

def get_os():
    s = platform.system().lower()
    if s == "darwin": return "macos"
    if s == "windows": return "windows"
    return "linux"

def expand_path(path, os_type):
    if os_type == "windows":
        for var in ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "TEMP", "PROGRAMFILES", "PROGRAMDATA"]:
            path = path.replace(f"%{var}%", os.environ.get(var, ""))
        return path
    return os.path.expanduser(path)

def file_metadata(filepath):
    try:
        stat = os.stat(filepath)
        return {
            "path": filepath,
            "size_bytes": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "accessed": datetime.fromtimestamp(stat.st_atime).isoformat(),
            "created": datetime.fromtimestamp(stat.st_ctime).isoformat(),
            "exists": True
        }
    except Exception as e:
        return {"path": filepath, "error": str(e), "exists": False}

def hash_file(filepath):
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except:
        return None

def scan_content_for_iocs(filepath, max_size=SEARCHED):
    """Searches the contents of one file with the patterns above."""
    try:
        if os.path.getsize(filepath) > max_size:
            return {"skipped": "file too large"}
        with open(filepath, "rb") as f:
            content = f.read().decode("utf-8", errors="ignore")
        
        findings = {"api_keys": [], "endpoints": [], "injection": [], "exfil": []}
        
        for category, patterns in LLM_PATTERNS.items():
            key = {"api_keys": "api_keys", "api_endpoints": "endpoints",
                   "prompt_injection_indicators": "injection",
                   "data_exfil_indicators": "exfil"}[category]
            for pattern, label in patterns:
                matches = [m.group(0) for m in re.finditer(pattern, content, re.IGNORECASE)]
                if matches:
                    findings[key].append({
                        "type": label,
                        "count": len(matches),
                        "sample": matches[0][:60]
                    })
        
        # leave out the kinds with nothing in them
        findings = {k: v for k, v in findings.items() if v}
        return findings if findings else None
    except Exception as e:
        return {"error": str(e)}

def collect_artifacts(output_dir, scan_content=True):
    os_type = get_os()
    print(f"\n[+] System: {SYSTEMS[os_type]}")
    print(f"[+] User: {getpass.getuser()}")
    print(f"[+] Host: {platform.node()}")
    print(f"[+] Output: {output_dir}\n")
    
    os.makedirs(output_dir, exist_ok=True)
    
    timeline = []
    inventory = []
    findings = []
    iocs = []
    left_out = []
    seen = set()   # two patterns can lead to the same file, and it is listed once
    
    print(f"[+] Looking in {len(ARTIFACT_LOCATIONS)} places...\n")
    
    for artifact_id, artifact in ARTIFACT_LOCATIONS.items():
        paths = artifact.get(os_type, [])
        for path_pattern in paths:
            expanded = expand_path(path_pattern, os_type)
            
            # a star in the path stands for any name
            matches = glob.glob(expanded) if "*" in expanded else ([expanded] if os.path.exists(expanded) else [])
            
            for match in matches:
                if os.path.isdir(match):
                    for root, dirs, files in os.walk(match):
                        if len(files) > MANY:
                            print(f"  [{artifact['category']:15s}] {root}")
                            leave_out(left_out, root, f"{len(files)} files in one folder, passed over")
                            continue
                        for fname in files:
                            full_path = os.path.join(root, fname)
                            if full_path in seen:
                                continue
                            seen.add(full_path)
                            process_file(full_path, artifact_id, artifact, timeline, inventory, findings, iocs, scan_content, left_out)
                elif match not in seen:
                    seen.add(match)
                    process_file(match, artifact_id, artifact, timeline, inventory, findings, iocs, scan_content, left_out)
    
    print(f"\n[+] What was found:")
    print(f"    Files: {len(inventory)}")
    print(f"    Events in the timeline: {len(timeline)}")
    print(f"    Files with a finding: {len(iocs)}")
    if left_out:
        print(f"    Too large, look at them yourself: {len(left_out)}")
    
    save_outputs(output_dir, timeline, inventory, iocs, os_type, scan_content, left_out)
    
    return {"timeline": timeline, "inventory": inventory, "iocs": iocs, "left_out": left_out}

def leave_out(left_out, path, reason):
    """Notes a file or a folder that is too large, for the screen and for the report."""
    left_out.append({"path": path, "reason": reason})
    print(f"      [!] {reason}")

def process_file(filepath, artifact_id, artifact, timeline, inventory, findings, iocs, scan_content, left_out):
    if not os.path.exists(filepath) or not os.path.isfile(filepath):
        return
    
    meta = file_metadata(filepath)
    if not meta.get("exists"):
        return
    
    entry = {
        "artifact_id": artifact_id,
        "tool": artifact["tool"],
        "category": artifact["category"],
        "path": filepath,
        "size_bytes": meta["size_bytes"],
        "modified": meta["modified"],
        "accessed": meta["accessed"],
        "evidence_value": artifact["evidence_value"]
    }
    
    if meta["size_bytes"] < HASHED:
        entry["sha256"] = hash_file(filepath)
    
    inventory.append(entry)
    timeline.append({
        "timestamp": meta["modified"],
        "event": "file_modified",
        "tool": artifact["tool"],
        "category": artifact["category"],
        "path": filepath,
        "size": meta["size_bytes"]
    })
    
    print(f"  [{artifact['category']:15s}] {filepath}")
    
    not_done = ["not hashed"] * (meta["size_bytes"] >= HASHED) + ["not searched"] * (scan_content and meta["size_bytes"] >= SEARCHED)
    if not_done:
        leave_out(left_out, filepath, f"{meta['size_bytes'] / 1048576:.1f} MB, {' and '.join(not_done)}")
    elif scan_content:
        ioc_findings = scan_content_for_iocs(filepath)
        if ioc_findings and not ioc_findings.get("error"):
            iocs.append({
                "path": filepath,
                "tool": artifact["tool"],
                "findings": ioc_findings
            })
            for cat, items in ioc_findings.items():
                for item in items:
                    print(f"      [!] {item['type']}, " + ("once" if item["count"] == 1 else f"{item['count']} times"))

def save_outputs(output_dir, timeline, inventory, iocs, os_type, searched=True, left_out=()):
    written = ["timeline.json"]
    
    timeline_sorted = sorted(timeline, key=lambda x: x["timestamp"], reverse=True)
    with open(f"{output_dir}/timeline.json", "w", encoding="utf-8") as f:
        json.dump({
            "metadata": {
                "tool": f"LLM-DFIR Triage v{VERSION}",
                "generated": datetime.now().isoformat(),
                "host": platform.node(),
                "user": getpass.getuser(),
                "os": os_type,
                "platform": platform.platform(),
                "left_out": list(left_out)
            },
            "timeline": timeline_sorted
        }, f, indent=2, default=str)
    
    if inventory:
        written.append("evidence_inventory.csv")
        with open(f"{output_dir}/evidence_inventory.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["artifact_id", "tool", "category", "path", "size_bytes", "modified", "accessed", "sha256", "evidence_value"])
            writer.writeheader()
            for entry in inventory:
                writer.writerow({k: entry.get(k, "") for k in writer.fieldnames})
    
    if iocs:
        written.append("iocs.json")
        with open(f"{output_dir}/iocs.json", "w", encoding="utf-8") as f:
            json.dump({
                "scan_time": datetime.now().isoformat(),
                "total_files_with_iocs": len(iocs),
                "findings": iocs
            }, f, indent=2)
    
    generate_html_report(output_dir, timeline_sorted, inventory, iocs, os_type, searched, left_out)
    written.append("report.html")
    
    print(f"\n[+] Outputs saved:")
    for name in written:
        print(f"    {output_dir}/{name}")

REPORT_CSS = """
:root{--paper:#ffffff;--ink:#1d1814;--soft:#5a5048;--line:#dcd7d0;--earth:#251f1a;--on:#f3efe9;--alert:#a8241b}
*{box-sizing:border-box}
html,body{overflow-x:clip}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
h1,h2,p,dl,dd{margin:0}
.wrap{max-width:1080px;margin:0 auto;padding:0 24px}
header{background:var(--earth);color:var(--on);padding:36px 0}
h1{font-size:30px;line-height:1.3;font-weight:600}
header p{margin-top:8px;overflow-wrap:anywhere}
.sum{display:flex;flex-wrap:wrap;gap:16px 56px;padding:28px 0;border-bottom:1px solid var(--line)}
.sum dt{font-size:15px;color:var(--soft)}
.sum dd{font-size:30px;line-height:1.3;font-weight:600;font-variant-numeric:tabular-nums}
section{padding:32px 0;border-bottom:1px solid var(--line)}
h2{font-size:20px;line-height:1.4;font-weight:600;margin-bottom:12px}
table{width:100%;border-collapse:collapse;font-size:15px}
th,td{padding:10px 16px 10px 0;border-top:1px solid var(--line);text-align:left;vertical-align:top}
thead th{border:0;padding-top:0;font-weight:400;color:var(--soft)}
td{overflow-wrap:anywhere}
.path,.when{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px}
.when{white-space:nowrap}
.alert{color:var(--alert);font-weight:600}
footer{color:var(--soft);font-size:15px}
footer.wrap{padding-block:28px 48px}
@media (max-width:700px){
thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
table,tbody,tr,td{display:block}
tr{padding:12px 0;border-top:1px solid var(--line)}
td{padding:1px 0;border:0}
td[data-l]::before{content:attr(data-l) ": ";color:var(--soft)}
.sum{gap:16px 40px}
}
@media print{tr{break-inside:avoid}}
"""

def generate_html_report(output_dir, timeline, inventory, iocs, os_type, searched=True, left_out=()):
    """The report. Paths and names come from the machine under investigation, so all of them are escaped."""
    counts = {}
    for entry in inventory:
        cat = entry.get("category", "Unknown")
        counts[cat] = counts.get(cat, 0) + 1
    def rows(items):
        return "".join("<tr>" + "".join(f'<td{a}>{escape(str(v))}</td>' for a, v in item) + "</tr>" for item in items)
    by_cat = rows([("", c), (' data-l="Files"', n)] for c, n in sorted(counts.items(), key=lambda x: -x[1]))
    found = rows([(' class="alert"', f["type"]), (' data-l="Times"', f["count"]), ("", i["tool"]), (' class="path"', i["path"])]
                 for i in iocs for kind in i["findings"].values() if isinstance(kind, list) for f in kind)
    recent = rows([(' class="when"', e["timestamp"][:19].replace("T", " ")), ("", e["tool"]), (' class="path"', e["path"])] for e in timeline[:50])
    changes = "The 50 most recent changes" if len(timeline) > 50 else "When each file last changed"
    when = datetime.now().strftime("%Y-%m-%d %H:%M")
    nothing = "No file was found in the places it looks in." if not inventory else "Nothing found in the files that were searched." if searched else "The contents were not searched."
    lists = f"""<section><h2>{changes}</h2><table><thead><tr><th>Changed</th><th>Tool</th><th>File</th></tr></thead><tbody>{recent}</tbody></table></section>
<section><h2>Files by category</h2><table><thead><tr><th>Category</th><th>Files</th></tr></thead><tbody>{by_cat}</tbody></table></section>""" if inventory else ""
    missed = rows([(' class="path"', x["path"]), ("", x["reason"])] for x in left_out)
    missed = f"""<section><h2>Too large to look into</h2><p>Look at these yourself.</p><table><thead><tr><th>File or folder</th><th>Why</th></tr></thead><tbody>{missed}</tbody></table></section>
""" if missed else ""
    full = " The full list is in evidence_inventory.csv." if inventory else ""
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LLM-DFIR triage of {escape(platform.node())}</title><style>{REPORT_CSS}</style></head>
<body>
<header><div class="wrap"><h1>Triage report</h1><p>{escape(platform.node())}, user {escape(getpass.getuser())}, {SYSTEMS[os_type]}, {when}</p></div></header>
<main class="wrap">
<dl class="sum"><div><dt>Files found</dt><dd>{len(inventory)}</dd></div><div><dt>Files with a finding</dt><dd>{len(iocs)}</dd></div><div><dt>Categories</dt><dd>{len(counts)}</dd></div></dl>
<section><h2>Findings</h2>{f'<table><thead><tr><th>What was found</th><th>Times</th><th>Tool</th><th>File</th></tr></thead><tbody>{found}</tbody></table>' if found else f'<p>{nothing}</p>'}</section>
{missed}{lists}
</main>
<footer class="wrap"><p>LLM-DFIR {VERSION}. A finding is a reason to look, not a conclusion.{full}</p></footer>
</body></html>"""
    with open(f"{output_dir}/report.html", "w", encoding="utf-8") as f:
        f.write(page)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Finds the files that tools built on language models leave on this machine")
    parser.add_argument("--output", default=f"./triage_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                       help="Folder for the output files")
    parser.add_argument("--no-content", action="store_true", help="Do not search the contents, only list and hash the files")
    parser.add_argument("--list-artifacts", action="store_true", help="List the 15 places it looks in, and stop")
    args = parser.parse_args()
    
    print(BANNER)
    
    if args.list_artifacts:
        print(f"[+] It looks in {len(ARTIFACT_LOCATIONS)} places:")
        cats = {}
        for aid, a in ARTIFACT_LOCATIONS.items():
            cats.setdefault(a["category"], []).append((aid, a["tool"]))
        for cat in sorted(cats):
            print(f"\n  {cat}:")
            for aid, tool in cats[cat]:
                print(f"    {tool} ({aid})")
        sys.exit(0)
    
    try:
        results = collect_artifacts(args.output, scan_content=not args.no_content)
        n = len(results["inventory"])
        print(f"\n[+] Done. {n} {'file' if n == 1 else 'files'} listed.")
        print(f"[+] Open {args.output}/report.html in a browser to read it.")
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(1)
