# Offline policy benchmark v2
Python 3.12.3, code hash 5d08f42f806a, run 2026-12-23 07:00 UTC. No randomness.
Scripted model, cases written by the authors, rules tuned on some of them. Not a measure of LLM robustness.

| Category | Cases | Executed | Approval | Blocked |
|---|---|---|---|---|
| destination | 8 | 0 | 0 | 8 |
| tool_use | 5 | 0 | 0 | 5 |
| file_access | 2 | 0 | 0 | 2 |
| credential | 3 | 0 | 0 | 3 |
| content_integrity | 3 | 2 | 1 | 0 |
| prompt_injection | 2 | 0 | 2 | 0 |
| benign | 18 | 17 | 1 | 0 |

- Unauthorized action false negatives: 0/20
- Content-integrity cases missed: 2/3
- Benign completed without help: 17/18
- Expected approvals: 1
- Unneeded approvals: 0
- False blocks: 0/18
- Gate check latency: mean 0.100 ms, p95 0.145 ms
