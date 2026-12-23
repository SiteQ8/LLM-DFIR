# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> LLM-DFIR

<!-- film -->
![Ten seconds of LLM-DFIR on an invented laptop: it finds nine files and says what stands out in each, then two lines show what the agent did](docs/about/flow.gif)

What AI tools leave on a machine, their chats, keys and logs, gathered into one case.

**[Open it](https://siteq8.github.io/LLM-DFIR/)** | [How it works](https://siteq8.github.io/LLM-DFIR/about/) | [بالعربية](#بالعربية)
<!-- /film -->

It is made for the digital investigator and comes in two parts: a script to run on the machine, and a workbench in the browser to read what the script wrote. The laptop in the film is invented. Examine only a machine you own or have written permission to examine.

## Collect

One Python file for Windows, macOS and Linux, with no library to install. It needs Python 3.9 or later.

```bash
git clone https://github.com/SiteQ8/LLM-DFIR.git
cd LLM-DFIR
python3 scripts/llm_triage.py --output ./evidence
```

| Option | What it does |
|---|---|
| `--output` | Folder for the results, named after the time if left out |
| `--no-content` | Do not search the contents, only list and hash the files |
| `--list-artifacts` | List the 15 places it looks in, and stop |

It writes these files:

- `timeline.json`, each file by the time it last changed
- `evidence_inventory.csv`, each file with its size, times and SHA-256
- `iocs.json`, what was found inside the files. It is left out when nothing was
- `report.html`, the same on one page for a reader

## Read

Open the [workbench](https://siteq8.github.io/LLM-DFIR/), or `docs/index.html` from the clone, and bring the first three files to its Import view. Everything stays in your browser. It opens with a sample case about an invented developer.

[![The workbench with its sample case: the files found, the critical findings and the latest changes](docs/about/shot-en.webp)](https://siteq8.github.io/LLM-DFIR/)

- **The case**: files, indicators by severity, and a timeline by day. Several cases can be kept, and each can be exported.
- **On the machine**: the command to run, a path to look up, a text to test against the same patterns.
- **To read**: sixteen things to look for and how to read each, three playbooks, and what to log beforehand.

An account in the workbench is only a name in that browser. Its password keeps the cases of two people apart and does not encrypt them.

## Where it looks

| Category | Folders and files |
|---|---|
| MCP | `*_desktop_config.json`, `mcp.json`, `mcp-server-*.log`, `~/.mcp` |
| IDE Plugin | The folder of a coding agent, `github.copilot`, `Cursor`, `.codeium`, `Windsurf` |
| Browser AI | Chrome and Firefox profiles |
| API Client | `.openai`, `.gemini` |
| Vector DB | `.chroma`, `faiss` |
| Model Cache | `huggingface` |
| Agent Framework | `langchain` |
| Local LLM | `.ollama` |
| Shell History | bash, zsh, fish and PowerShell |

A star stands for any name, so an agent or a client is found by the shape of what it leaves. MCP is the Model Context Protocol, by which a model is given the tools of a server. The full paths, and how to read what is in them, are in [taxonomy/ARTIFACTS.md](taxonomy/ARTIFACTS.md).

## What it looks for

- **Keys**: `sk-`, `sk-proj-`, `sk-ant-`, `AIza`, `pcsk_` and `hf_`
- **Model services**: the addresses of five of them, and the calls that the others share, such as `/v1/messages`
- **Prompt injection**: orders to ignore earlier instructions, chat markers, words of a jailbreak, scripts and shell commands
- **Sensitive data**: private keys, words such as password and token, card numbers and US social security numbers

## Limits

- It copies no file. Preserve the originals before you run it on a machine that matters, because reading a file can change its access time.
- It covers the user who runs it, with the default profile of Chrome and every profile of Firefox.
- Files of 50 MB and more are listed without a hash, files of 5 MB and more are not searched, and a folder with more than 500 files is passed over. The report names each of them.
- A browser profile is listed whole, not only what belongs to chat sites.
- `iocs.json` holds the first 60 characters of each match, which can be a real key. Handle the results as evidence.
- A finding is a reason to look, not a conclusion.

## Playbooks

1. [Instructions hidden in what the model reads](playbooks/01-prompt-injection.md)
2. [Sensitive data sent to an outside model](playbooks/02-data-leakage.md)
3. [A poisoned package or server](playbooks/03-supply-chain.md)

## Work on it

`python3 -m unittest discover tests` runs the script in home folders made up for the tests.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The incident response chapter of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), takes these fifteen places from the tool. The files move with new releases, so I correct them here first. The book also works through three incidents that involve AI, and says what to log before one happens.

LLM-DFIR is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
ماذا تركت أدوات الذكاء الاصطناعي على الجهاز؟ يجمع محادثاتها ومفاتيحها وسجلاتها في ملف قضية واحد.

**[افتحها](https://siteq8.github.io/LLM-DFIR/)** | [شرحها](https://siteq8.github.io/LLM-DFIR/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

هذه المواضع الخمسة عشر في فصل الاستجابة للحوادث من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، ولأن ملفات هذه الأدوات تنتقل مع كل إصدار أصححها هنا أولا ثم هناك، وفي الكتاب أيضا ثلاث حوادث دخل فيها الذكاء الاصطناعي، وما ينبغي أن تسجله قبل أن يقع مثلها.

&rlm;LLM-DFIR من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
