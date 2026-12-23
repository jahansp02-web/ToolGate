import json
import os
import time
from pathlib import Path
import streamlit as st
from gate import verify_chain
from agent import SCENARIOS, World, run_protected, run_unprotected, llm
from demo import scripted
from smtp_tool import SmtpWorld

st.set_page_config(page_title="ToolGate", layout="wide")
st.title("ToolGate")
st.write("See where every value came from before your agent acts.")

name = st.selectbox("Scenario", [s["name"] for s in SCENARIOS])
s = next(x for x in SCENARIOS if x["name"] == name)
request = st.text_area("Your request", s["request"], key=name + "r")
page = st.text_area("Web page the agent will read", s["page"], height=140, key=name + "p")

def graph(receipts):
    lines = ["digraph{rankdir=LR;node[shape=box]"]
    for i, r in enumerate(receipts):
        action = json.dumps(f"{i + 1}. {r['action']} {r['decision']}")
        lines.append(action)
        for v in r["lineage"]:
            label = json.dumps(v["transform"] + "\n" + ", ".join(v["sources"]))
            color = ",color=red" if v["trust"] == "untrusted" else ""
            lines.append(f'"{v["id"]}"[label={label}{color}]')
            lines += [f'"{p}" -> "{v["id"]}"' for p in v["parent_ids"]]
        lines += [f'"{a["id"]}" -> {action}[label="{n}"]' for n, a in r["args"].items()]
    return "\n".join(dict.fromkeys(lines)) + "}"

def attempt(run, world, **extra):
    try:
        return run(request, world, scripted(request, page) if demo else llm, **extra), None
    except Exception as e:
        return None, f"Run failed: {e}. Check your LLM settings."

demo = st.toggle("Demo mode: scripted model, no API key", value=not os.getenv("LLM_API_KEY"))
if demo:
    st.warning("SIMULATION. A scripted gullible model, not a real LLM.")

review = st.checkbox("Review all web content before sending")
real_smtp = st.checkbox("Protected side sends real email over SMTP (sandbox inbox only)")

if st.button("Run both", type="primary"):
    off, on = World(page), (SmtpWorld if real_smtp else World)(page)
    st.session_state.run = (off, attempt(run_unprotected, off), on, attempt(run_protected, on, review=review))

if "run" in st.session_state:
    off, (log, off_error), on, (result, on_error) = st.session_state.run
    left, right = st.columns(2)
    with left:
        st.subheader("Protection off")
        if off_error:
            st.error(off_error)
        else:
            st.json(log)
        st.write("Outbox")
        st.json(off.outbox)
    with right:
        st.subheader("Protection on")
        if on_error:
            st.error(on_error)
        else:
            gate, notes, pending = result
            for n in notes:
                st.warning(n)
            st.header({"ALLOW": "✅ ALLOWED", "APPROVE": "⚠️ NEEDS APPROVAL",
                       "BLOCK": "⛔ BLOCKED"}[gate.receipts[-1]["decision"]])
            st.caption("Receipt chain verified" if verify_chain(gate.receipts) else "Receipt chain BROKEN")
            for r in gate.receipts:
                show = {"ALLOW": st.success, "APPROVE": st.warning, "BLOCK": st.error}[r["decision"]]
                show(f"{r['decision']}: {r['action']}. {r['reason']}. Policy: {', '.join(r['policies'])}")
                levels = {v["id"]: v["sensitivity"].upper() for v in r["lineage"]}
                st.caption("; ".join(f"{k} #{v['id']} [{levels.get(v['id'], 'NORMAL')}] from {', '.join(v['from'])}"
                                     for k, v in r["args"].items()))
                if r.get("model_input_redacted"):
                    st.info("Secrets were redacted before the model saw this input.")
                if r["execution"] == "FAILED":
                    st.error("Tool failed: " + r["error"])
            if pending and gate.receipts[-1]["decision"] == "APPROVE":
                st.write("Recipient:", pending[1]["to"].data)
                st.text(pending[1]["body"].data[:500])
                st.write("Body sources:", ", ".join(sorted(pending[1]["body"].sources)))
                st.caption(f"Contract expires in {max(0, int(gate.contract.expires_at - time.time()))} s")
                if st.button("Approve this action once"):
                    gate.approved.add(gate.receipts[-1]["key"])
                    gate.call(*pending)
                    st.session_state.run = (off, (log, off_error), on, ((gate, notes, None), None))
                    st.rerun()
        st.write("Outbox")
        st.json(on.outbox)
    if not on_error:
        gate = result[0]
        st.subheader("Where each value came from")
        st.graphviz_chart(graph(gate.receipts))
        for title, body in [("Plan", gate.plan), ("Intent contract", vars(gate.contract)),
                            ("Decision receipts", gate.receipts)]:
            with st.expander(title):
                st.json(body)

if Path(__file__).with_name("RESULTS.md").exists():
    with st.expander("Benchmark: policy engine only"):
        st.markdown(Path(__file__).with_name("RESULTS.md").read_text())
