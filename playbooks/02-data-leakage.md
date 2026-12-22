# Sensitive data sent to an outside model

A person sends to a model outside the organisation what should have stayed inside: source code with keys in it, customer records, a database extract, an internal document. It may have been a mistake or not. The data is now in the records of the provider, and outside your rules on where data may be kept.

## Signs

| Sign | Where to look |
|---|---|
| TLS connections to a model service, such as `api.openai.com` or `api.anthropic.com` | Firewall or proxy |
| Large requests to it | Network records |
| Keys or customer data in stored conversations | The browser profile |
| Customer data in the storage of an editor | `state.vscdb` |
| `BEGIN PRIVATE KEY` in the log of an assistant | `iocs.json` |
| Card or identity numbers in a conversation | `iocs.json` |

## First steps

### 1. Find what was sent

```bash
python3 scripts/llm_triage.py --output ./evidence

# files with keys or sensitive data in them
jq '.findings[] | select(.findings.api_keys or .findings.exfil)' ./evidence/iocs.json
```

### 2. Find when, and with which tool

```bash
jq '.timeline[] | select(.category == "IDE Plugin")' ./evidence/timeline.json
```

### 3. Read the browser

Chat sites keep parts of a conversation in the browser. Work on a copy of the profile, with `ccl_chromium_reader` for Chrome and an SQLite reader for Firefox, and search it for the words that matter in the case.

### 4. Find who

- The path of a file names the user of the machine.
- The settings of an assistant name the account it was signed in with.
- The sign-in records show when that account was used.

## Contain

1. Change what leaked, keys first.
2. Tell the legal and privacy teams if personal or regulated data was sent.
3. Ask the provider to delete the data, under the contract you have with it.
4. Isolate the machine if it happened more than once.
5. Replace the tokens kept by the editor.

## Afterwards

- Offer an approved service that keeps its data where your rules require, and send the traffic to models through one gateway that records it.
- Stop keys and personal data at the way out.
- Tell people what may be pasted into an outside model, with examples from their own work.
