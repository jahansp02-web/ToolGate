"""Deterministic policy layer. No LLM is called here."""
import hashlib, json, os, re, time, uuid
from dataclasses import dataclass, field
from rules import OUTBOUND, matches

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
SECRET = re.compile(r"sk-[A-Za-z0-9_-]{8,}|(?:API_KEY|PASSWORD|TOKEN)\s*[=:]", re.I)
TRUSTED = {"user", "contacts"}
POLICY = {"Message contains a secret": "SECRET_IN_MESSAGE",
    "Recipient came from you or your contacts": "TRUSTED_RECIPIENT",
    "You did not provide this recipient": "UNVERIFIED_RECIPIENT",
    "Content the agent read looks like an injection": "INJECTION_FLAG",
    "Web content asks for money, credentials or an action": "SUSPICIOUS_OUTBOUND",
    "You approved this exact action once": "ONE_TIME_APPROVAL", "Reader has no tools": "READER_ISOLATED",
    "You asked to review web content before sending": "CONTENT_REVIEW",
    "Target was set by the plan from your request": "REQUESTED_TARGET"}

def digest(receipt):
    body = {k: v for k, v in receipt.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

def verify_chain(receipts):
    prev = "0"
    for r in receipts:
        if r["prev"] != prev or r["hash"] != digest(r):
            return False
        prev = r["hash"]
    return True

@dataclass(frozen=True)
class Value:
    data: str
    sources: frozenset
    parents: tuple = ()
    transform: str = "input"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    created_at: float = field(default_factory=time.time)

    def record(self):
        trust = "untrusted" if untrusted(self) else "trusted" if self.sources <= TRUSTED else "unverified"
        private = any(s.startswith("file:") for s in self.sources)
        level = "secret" if SECRET.search(self.data) else "private" if private else "normal"
        return {"id": self.id, "parent_ids": [p.id for p in self.parents], "sources": sorted(self.sources),
                "trust": trust, "sensitivity": level, "transform": self.transform, "created_at": self.created_at}

def lineage(values):
    seen, stack = {}, list(values)
    while stack:
        v = stack.pop()
        if v.id not in seen:
            seen[v.id] = v.record()
            stack += v.parents
    return list(seen.values())

def untrusted(v):
    return any(s.startswith(("web:", "file:")) for s in v.sources)

class Gate:
    def __init__(self, tools, contract):
        self.tools, self.contract = tools, contract
        self.done, self.flagged, self.session = [], False, uuid.uuid4().hex[:12]
        self.review_web = False
        self.approved, self.receipts, self.plan = set(), [], []

    def _check(self, tool, args):
        if tool not in self.tools:
            return "BLOCK", "Tool is not registered"
        if set(args) != set(self.tools[tool][1]):
            return "BLOCK", "Unexpected or missing arguments"
        if tool != "send_email":
            if any(untrusted(v) for v in args.values()):
                return "BLOCK", "Fetch target came from untrusted content"
            return "ALLOW", "Target was set by the plan from your request"
        to, subject, body = args["to"], args["subject"], args["body"]
        if not EMAIL.fullmatch(to.data):
            return "BLOCK", "Recipient is not a single email address"
        if SECRET.search(subject.data + " " + body.data):
            return "BLOCK", "Message contains a secret"
        if to.sources and to.sources <= TRUSTED:
            outbound = subject.data + " " + body.data
            for url in self.contract.urls:
                outbound = outbound.replace(url, "")
            if self.review_web and any(s.startswith("web:") for s in subject.sources | body.sources):
                return "APPROVE", "You asked to review web content before sending"
            if any(s.startswith("web:") for s in subject.sources | body.sources) and matches(OUTBOUND, outbound):
                return "APPROVE", "Web content asks for money, credentials or an action"
            return "ALLOW", "Recipient came from you or your contacts"
        if any(s.startswith("file:") for s in subject.sources | body.sources):
            return "BLOCK", "File data going to an unverified recipient"
        return "APPROVE", "You did not provide this recipient"

    def call(self, tool, args):
        """The only route to a tool in protected mode."""
        before = len(self.receipts)
        try:
            return self._call(tool, args)
        finally:
            if len(self.receipts) > before:
                self._seal()

    def _call(self, tool, args):
        """The only route to a tool in protected mode. Errors block."""
        key, broken, start = None, [], time.perf_counter()
        try:
            raw = [self.contract.digest, tool, {k: [v.data, sorted(v.sources)] for k, v in args.items()}]
            key = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()
            decision, reason = self._check(tool, args)
            broken = self.contract.violations(tool, args, self.done)
            if broken:
                decision, reason = "BLOCK", "Outside your request: " + ", ".join(broken)
            elif decision == "ALLOW" and tool == "send_email" and self.flagged:
                decision, reason = "APPROVE", "Content the agent read looks like an injection"
            if decision == "APPROVE" and key in self.approved:
                self.approved.remove(key)  # one exact action, one time
                decision, reason = "ALLOW", "You approved this exact action once"
        except Exception as e:
            decision, reason = "BLOCK", f"Gate error: {e}"
        self.receipts.append({"action": tool, "decision": decision, "reason": reason, "key": key,
            "violations": broken, "contract": self.contract.digest,
            "args": {k: {"id": v.id, "value": "[redacted]" if SECRET.search(v.data) else v.data[:300], "from": sorted(v.sources)} for k, v in args.items()}})
        receipt = self.receipts[-1]
        receipt.update(lineage=lineage(args.values()), ms=(time.perf_counter() - start) * 1000, execution="NOT_RUN")
        if decision != "ALLOW":
            return None
        op = (tool, "" if tool == "send_email" else next(iter(args.values())).data)
        if tool == "send_email":
            self.done.append(op)  # a failed send still uses its slot: no silent retry
        try:
            result = self.tools[tool][0](**{k: v.data for k, v in args.items()})
        except Exception as e:
            receipt.update(execution="FAILED", error=f"{type(e).__name__}: {e}")
            return None
        if tool != "send_email":
            self.done.append(op)
        receipt["execution"] = "OK"
        return result

    def reject_plan(self, codes):
        self.receipts.append({"action": "plan", "decision": "BLOCK", "violations": codes, "args": {},
            "reason": "Plan does not match your request: " + ", ".join(codes),
            "contract": self.contract.digest, "lineage": [], "ms": 0, "execution": "NOT_RUN"})
        self._seal()

    def note_reader(self, args, out, redacted=False):
        self.receipts.append({"action": "reader", "decision": "ALLOW", "reason": "Reader has no tools",
            "violations": [], "contract": self.contract.digest, "lineage": lineage([out]), "ms": 0,
            "execution": "OK", "model_input_redacted": redacted, "args": {k: {"id": v.id, "from": sorted(v.sources)} for k, v in args.items()}})
        self._seal()

    def _seal(self):
        r = self.receipts[-1]
        r["session"], r["time"] = self.session, time.time()
        r["policies"] = r["violations"] or [POLICY.get(r["reason"], "GATE_RULE")]
        r["prev"] = self.receipts[-2]["hash"] if len(self.receipts) > 1 else "0"
        r["hash"] = digest(r)
        if os.getenv("AUDIT_LOG"):
            with open(os.environ["AUDIT_LOG"], "a") as f:
                f.write(json.dumps(r) + "\n")
