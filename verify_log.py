"""Usage: python verify_log.py audit.jsonl"""
import json, sys
from gate import verify_chain
runs = {}
for line in open(sys.argv[1]):
    r = json.loads(line)
    runs.setdefault(r["session"], []).append(r)
bad = [s for s, receipts in runs.items() if not verify_chain(receipts)]
print(f"{len(runs)} sessions, broken: {bad or 'none'}")
sys.exit(bool(bad))
