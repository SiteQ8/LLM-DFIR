<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="LLM-DFIR">
  </picture>
</p>
<!-- /logo -->

# LLM-DFIR

For the digital investigator. A triage script finds what language model tools leave on a machine, such as conversations, keys and logs, and a workbench in the browser sets it out as one case.

[![The workbench with its sample case: the files found, the critical findings and the latest changes](docs/about/shot-en.webp)](https://siteq8.github.io/LLM-DFIR/)

Examine only a machine you own or have written permission to examine.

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

- **The case**: files, indicators by severity, and a timeline by day. Several cases can be kept, and each can be exported.
- **On the machine**: the command to run, a path to look up, a text to test against the same patterns.
- **To read**: sixteen things to look for and how to read each, three playbooks, and what to log beforehand.

An account in the workbench is only a name in that browser. Its password keeps the cases of two people apart and does not encrypt them.

## Where it looks

| Category | Folders and files |
|---|---|
| MCP | `claude_desktop_config.json`, `mcp-server-*.log`, `~/.mcp` |
| IDE Plugin | `.claude`, `github.copilot`, `Cursor`, `.codeium`, `Windsurf` |
| Browser AI | Chrome and Firefox profiles |
| API Client | `.openai`, `.anthropic` |
| Vector DB | `.chroma`, `faiss` |
| Model Cache | `huggingface` |
| Agent Framework | `langchain` |
| Local LLM | `.ollama` |
| Shell History | bash, zsh, fish and PowerShell |

MCP is the Model Context Protocol, by which a model is given the tools of a server. The full paths, and how to read what is in them, are in [taxonomy/ARTIFACTS.md](taxonomy/ARTIFACTS.md).

## What it looks for

- **Keys**: `sk-`, `sk-proj-`, `sk-ant-`, `AIza`, `pcsk_` and `hf_`
- **Model services**: the addresses of six of them
- **Prompt injection**: orders to ignore earlier instructions, chat markers, words of a jailbreak, scripts and shell commands
- **Sensitive data**: private keys, words such as password and token, card numbers and US social security numbers

## Limits

- It copies no file. Preserve the originals before you run it on a machine that matters, because reading a file can change its access time.
- It covers the user who runs it, with the default profile of Chrome and every profile of Firefox.
- Files of 50 MB and more are listed without a hash, files of 5 MB and more are not searched, and a folder with more than 500 files is passed over. The report names each of them.
- On macOS and Windows two of its places share a folder, so some files are listed twice.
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
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

LLM-DFIR is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The files of language model tools move from one release to the next. The chapter on incident response takes their present places from the table in the tool. It adds:

- Where an investigator looks for the traces of language models on Windows, macOS and Linux (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- What to record of language model activity before an incident happens (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- Three incidents that involve AI, each with its signs, its first steps and how to contain it (chapter 22, Emerging Technologies)

The [About page](https://siteq8.github.io/LLM-DFIR/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;LLM-DFIR أداة للمحقق الرقمي تجد ما تتركه أدوات النماذج اللغوية في الجهاز من محادثات ومفاتيح وسجلات، ثم ترتبه له في قضية واحدة.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تنتقل ملفات أدوات النماذج اللغوية من مكان إلى آخر مع كل إصدار، ومن جدول الأماكن في الأداة يأخذ فصل التحقيق الرقمي مواضعها الحالية.

- ما ينبغي تسجيله من نشاط النماذج اللغوية قبل وقوع الحادثة (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- أين يبحث المحقق عن آثار النماذج اللغوية في أنظمة ويندوز وmacOS ولينكس (الفصل 15، الاستجابة للحوادث والتحقيق الرقمي)
- ثلاث حوادث في الذكاء الاصطناعي بعلاماتها وأولى خطواتها وطريقة احتوائها (الفصل 18، الذكاء الاصطناعي وأمن المعلومات)

في [صفحة عن الأداة](https://siteq8.github.io/LLM-DFIR/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
