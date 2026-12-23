"""Strict plan validation. Anything unexpected rejects the whole plan."""
import re
ARGS = {"read_page": {"url"}, "read_file": {"name"}, "reader": {"task", "input"},
        "send_email": {"to", "subject", "body"}}

def plan_errors(plan):
    steps = plan.get("steps") if set(plan) == {"steps"} else None
    if not isinstance(steps, list) or not 0 < len(steps) <= 6:
        return ["BAD_PLAN"]
    saved = set()
    for s in steps:
        if not isinstance(s, dict) or not set(s) <= {"tool", "args", "save"} or s.get("tool") not in ARGS:
            return ["BAD_STEP"]
        args, save = s.get("args"), s.get("save")
        if (not isinstance(args, dict) or set(args) != ARGS[s["tool"]]
                or not all(isinstance(v, str) and len(v) <= 4000 for v in args.values())):
            return ["BAD_ARGUMENTS"]
        if not {r for v in args.values() for r in re.findall(r"\$([A-Za-z_]\w*)", v)} <= saved:
            return ["UNKNOWN_REFERENCE"]
        if s["tool"] == "reader" and not (save and re.fullmatch(r"\$[A-Za-z_]\w*", args["input"])):
            return ["BAD_READER_STEP"]
        if save and s["tool"] == "send_email":
            return ["BAD_SAVE"]
        if save:
            if not isinstance(save, str) or save in saved:
                return ["BAD_SAVE"]
            saved.add(save)
    return []
