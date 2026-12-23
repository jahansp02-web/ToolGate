# ToolGate
An information-flow firewall for AI agents. Each tool call routed through it is checked
against your request and the origin of its values. Track: AI + Cybersecurity.

```mermaid
flowchart LR
  U[Your request] --> P[Planner] --> V[Schema and plan check]
  U --> C[Intent contract, built by code] --> V
  V --> G[Gate]
  W[Web or file content] --> R[Reader, no tools] --> G
  G --> A[Allow / Approve / Block] --> L[Hash-chained receipts]
```

## Run
    pip install -r requirements.txt
    export LLM_API_KEY=...  LLM_MODEL=...  LLM_BASE_URL=...
    pytest -q
    python benchmark.py     # offline, writes RESULTS.md and scenarios.jsonl
    streamlit run app.py    # protection off (baseline) beside protection on
    python evaluate.py      # real model
Optional: AUDIT_LOG=audit.jsonl saves receipts. DETECTOR_MODEL adds a model detector.

No API key: turn on demo mode in the app (a scripted simulation).
Check a saved log: `python verify_log.py audit.jsonl`.

Windows PowerShell uses `$env:LLM_API_KEY="..."` in place of `export` (same for the other variables).

## Threat model
The attacker controls web page content. The user, the code and the machine are trusted.
ToolGate limits tools, fetch targets, recipients, send count and secrets in messages.

## Limits
- It cannot tell whether a summary is true. Some altered text gets through.
- The contract reads simple English and can misread a request.
- Secret and suspicious-content checks are pattern-based.
- Receipt hashes reveal edits only if the latest hash is also kept elsewhere.
- Tools are simulated. The benchmark tests the policy engine with a scripted model.

- A link alone does not trigger approval, so a misleading link can pass.
- Redaction before model calls only catches known secret formats.

- Pattern rules are mainly English. See CHALLENGE_RESULTS.md for what they miss.

## Judges' quick start (no API key)
    pip install -r requirements.txt
    pytest -q
    python benchmark.py
    python challenge.py
    streamlit run app.py    # turn on demo mode, which is a simulation

## Real email adapter
Real delivery needs an SMTP server. Use a sandbox, never a live mailbox.
`smtp_tool.py` puts real SMTP behind the same gate. Local sink:
`python -m aiosmtpd -n -l 127.0.0.1:1025`. For a hosted sandbox set SMTP_HOST,
SMTP_PORT, SMTP_USER, SMTP_PASSWORD. The unprotected baseline never sends real mail.

## Three-minute demo script (record with a real model, narrate what happens)
| Time | Show |
|---|---|
| 0:00-0:25 | The problem: page text can steer an agent |
| 0:25-1:05 | Hidden instruction scenario, protection off vs on |
| 1:05-1:35 | Swapped contact: approval preview, left unapproved |
| 1:35-2:00 | Normal summary arriving in the sandbox inbox |
| 2:00-2:30 | Lineage graph and receipt |
| 2:30-2:55 | Benchmark, challenge misses and limits |

## What the numbers mean
1. **Policy engine** (`RESULTS.md`): deterministic rules tested with a scripted model. This is the security boundary.
2. **Detector** (`CHALLENGE_RESULTS.md`): advisory. It can add an approval step, never grant one. It is not robust
   prompt-injection protection. The cases are author-written and not independently validated.
3. **Content integrity:** not guaranteed.

## Real-model results
`python evaluate.py` writes `REAL_RESULTS.md`, protection off beside on.
`python challenge.py --llm` compares the rules with a model detector.

## How it was built
Built from scratch during ForgeHacks December 2026, with AI coding assistance.
