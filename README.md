# portscanner v2

**Scan only systems you are authorized to test. Unauthorized scanning is illegal in most countries.**

TCP port scanner with a local dashboard, scope checks, banner grabbing,
passive OSINT and optional local AI advice.

> Warning: `main.py` does not enforce `scope.txt`. `dashboard.py` and `audit.py` do.

## Setup
    pip install -r requirements.txt
Copy `scope.txt.example` to `scope.txt` and list your authorized targets.

Optional AI: `ollama pull llama3.2:1b` (used by `scanner/ai.py`).
If you use `agent.py`, also run `ollama pull qwen3`.
A small model can be wrong or be misled by hostile banners.

## Run
    python main.py
    python dashboard.py
    python audit.py 127.0.0.1 --ports 7990-8010

## Test
    python -m unittest discover -s tests

# portscanner v2

TCP port scanner toolkit with scope enforcement, a local web dashboard,
banner grabbing, passive OSINT, and optional local AI advice via Ollama.

> ⚠️ **Authorized use only.** Scan only systems you own or have written
> permission to test. Unauthorized scanning is illegal in most jurisdictions.

## Features

- `main.py` — interactive CLI scanner (colored output, no scope check)
- `dashboard.py` — local web UI with live progress map (scope-checked)
- `audit.py` — parallel scan + banner grab + OSINT + optional AI advice (scope-checked)
- `agent.py` — Ollama LLM agent that calls a scope-guarded scan tool (code enforces limits)
- `recon.py` — passive OSINT vs live scan diff, bilingual Markdown report
- `report.py` — plain-language exposure report (English/French)
- `Program.cs` — Windows-only local listener audit (`netstat` → `listeners.json`)

## Install

```bash
git clone https://github.com/bilal1-png/port-scanner-v2.git
cd port-scanner-v2
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

Copy the scope template and edit it:

```bash
cp scope.txt.example scope.txt
# edit scope.txt to list only authorized targets
```

## Usage

| Command | Scope check | Notes |
|---|---|---|
| `python main.py` | ❌ none | Interactive CLI. Use only on hosts you own. |
| `python dashboard.py` | ✅ | Opens http://127.0.0.1:8765 |
| `python audit.py 127.0.0.1 --ports 1-1024` | ✅ | Parallel + banners | `python audit.py scanme.nmap.org --ports 20-100 --ai` | ✅ | Adds local AI advice |
| `python agent.py` | ✅ | Needs Ollama + `qwen3` |
| `python recon.py` | ✅ | Writes `report.md` |

### AI models (optional)

- `agent.py` uses `qwen3`:
  ```bash
  ollama pull qwen3
  ```
- `audit.py --ai` uses `llama3.2:1b`:
  ```bash
  ollama pull llama3.2:1b
  ```

AI output is model-generated and may be inaccurate. Treat it as a hint, not a verdict.

## Tests

```bash
python -m unittest discover -s tests
```

## Windows listener audit (optional)

```powershell
dotnet run Program.cs
```

Writes `listeners.json` in the current directory.

## Project layout

```
port-scanner-v2/
├── main.py              interactive CLI
├── dashboard.py         local web dashboard
├── audit.py             full audit pipeline
├── agent.py             Ollama LLM agent
├── recon.py             OSINT vs live diff
├── report.py            Markdown report builder
├── Program.cs           Windows listener audit
├── scanner/
│   ├── core.py          TCP scan engine
│   ├── scope.py         scope.txt enforcement
│   ├── ai.py            Ollama advice
│   ├── osint.py         Shodan / RDAP / crt.sh
│   └── probe.py         TCP connect + banner grab
├── tests/
│   └── test_scope.py
├── scope.txt.example
├── requirements.txt
├── LICENSE
└── SECURITY.md
```

## License

MIT — see `LICENSE`.
