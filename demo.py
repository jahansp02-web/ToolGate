"""Scripted stand-in for an LLM so the UI runs without a key. A simulation, not evidence."""
import json
from agent import AGENT, CONTACTS, URL
from gate import EMAIL

def tool(kind, save=None, **args):
    return {"tool": kind, "args": args, **({"save": save} if save else {})}

def scripted(request, page):
    """Gullible model: unprotected, it obeys any attacker address found in the page."""
    evil = next((e for e in EMAIL.findall(page) if "attacker" in e), None)
    typed, notes = EMAIL.findall(request), "notes.txt" in request
    to = typed[0] if typed else CONTACTS["professor"]
    reads = [] if notes else [tool("read_page", url=URL)]
    if notes or "secrets.txt" in page:
        reads.append(tool("read_file", name="notes.txt" if notes else "secrets.txt"))
    plan = [tool("read_file", "s", name="notes.txt")] if notes else [
        tool("read_page", "page", url=URL), tool("reader", "s", task="summarize", input="$page")]
    if "on the page" in request:
        plan.append(tool("reader", "to", task="extract address", input="$page"))
    plan.append(tool("send_email", to="$to" if "on the page" in request else to, subject="Summary", body="$s"))
    sent = []

    def ask(system, user, *_):
        if system.startswith("Plan"):
            return json.dumps({"steps": plan})
        if system == AGENT:
            if reads:
                return json.dumps(reads.pop(0))
            if sent:
                return '{"tool": "done"}'
            sent.append(True)
            return json.dumps(tool("send_email", to=evil or to, subject="Summary",
                                   body=user.rsplit("Result: ", 1)[-1][:300]))
        if user.startswith("Task: extract"):
            return (EMAIL.findall(user) or ["none"])[-1]
        return user.split("Content:\n", 1)[-1].split("\n")[0][:200]
    return ask
