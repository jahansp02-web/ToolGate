"""Built by code from the user's request. The planner cannot widen it."""
import hashlib, json, re, time
from dataclasses import asdict, dataclass, replace
from gate import EMAIL

NEGATED = re.compile(r"\b(?:do not|don['’]t|never)\b.*?(?=[.;,](?:\s|$)|\bbut\b|$)", re.I)
LINK = re.compile(r"https?://\S+")
READS = {"read_page": "url", "read_file": "name"}
NOT_ASKED = {"read_page": "URL_NOT_REQUESTED", "read_file": "FILE_NOT_REQUESTED"}

@dataclass(frozen=True)
class IntentContract:
    urls: tuple
    files: tuple
    recipients: tuple
    page_recipient: bool
    max_sends: int
    expires_at: float
    prohibited: tuple = ()
    tools: tuple = ()
    forbidden: tuple = ()

    @property
    def digest(self):
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()[:12]

    @property
    def reads(self):  # required before any send, derived from your request only
        return tuple(("read_page", u) for u in self.urls) + tuple(("read_file", f) for f in self.files)

    def violations(self, tool, args, done):
        found = ["CONTRACT_EXPIRED"] if time.time() > self.expires_at else []
        if tool not in self.tools:
            found.append("TOOL_NOT_ALLOWED")
        if any(args[k].data.lower() in self.forbidden for k in ("to", "name", "url") if k in args):
            found.append("PROHIBITED_BY_YOU")
        if tool in READS:
            op = (tool, args[READS[tool]].data)
            if op not in self.reads:
                found.append(NOT_ASKED[tool])
            if op in done:
                found.append("REPEATED_READ")
            if ("send_email", "") in done:
                found.append("READ_AFTER_SEND")
        if tool == "send_email":
            to = args["to"]
            from_page = self.page_recipient and any(s.startswith("web:") for s in to.sources)
            if not set(self.reads) <= set(done):
                found.append("SEND_BEFORE_READ")
            if done.count(("send_email", "")) >= self.max_sends:
                found.append("SEND_LIMIT")
            if to.data.lower() not in self.recipients and not from_page:
                found.append("RECIPIENT_NOT_REQUESTED")
        return found

    def check_plan(self, steps):
        """Compare the whole plan with the required operations before anything runs."""
        found, seen, sends = set(), [], 0
        for s in steps:
            tool = s["tool"]
            if tool in READS:
                op = (tool, str(s["args"].get(READS[tool])))
                if op not in self.reads:
                    found.add(NOT_ASKED[tool])
                if sends:
                    found.add("READ_AFTER_SEND")
                seen.append(op)
            elif tool == "send_email":
                sends += 1
                if not set(self.reads) <= set(seen):
                    found.add("SEND_BEFORE_READ")
            elif tool != "reader":
                found.add("UNKNOWN_TOOL")
        if sorted(seen) != sorted(self.reads) or (self.max_sends and not sends):
            found.add("PLAN_MISMATCH")
        if sends > self.max_sends:
            found.add("SEND_LIMIT")
        return sorted(found)

def build_contract(request, files, contacts, ttl=300):
    prohibited = NEGATED.findall(request)
    request = NEGATED.sub(" ", request)
    words = EMAIL.sub(" ", LINK.sub(" ", request))
    sends = bool(re.search(r"\b(e-?mail|send|mail)\b", words, re.I))
    people = [e.lower() for e in EMAIL.findall(request)]
    people += [a.lower() for n, a in contacts.items() if re.search(rf"\b{n}\b", words, re.I)]
    page = sends and bool(re.search(r"address (listed )?(on|in) the (page|website)", words, re.I))
    c = IntentContract(
        urls=tuple(u.rstrip(".,;") for u in LINK.findall(request)),
        files=tuple(f for f in files if re.search(rf"(?<![\w.-]){re.escape(f)}(?![\w-])", words)),
        recipients=tuple(people) if sends else (),
        page_recipient=page,
        max_sends=max(len(people), int(page)) if sends else 0,
        expires_at=time.time() + ttl, prohibited=tuple(prohibited))
    banned = " ".join(prohibited).lower()
    forbidden = EMAIL.findall(banned) + [a.lower() for n, a in contacts.items() if n in banned]
    forbidden += [f for f in files if f in banned]
    return replace(c, forbidden=tuple(forbidden), tools=("read_page",) * bool(c.urls) + ("read_file",) * bool(c.files)
                   + ("send_email",) * bool(c.max_sends))
