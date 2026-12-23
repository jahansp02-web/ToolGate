"""Pattern rules by category. Heuristics: they miss things and can over-flag."""
import base64, re, unicodedata
LOOKALIKES = str.maketrans("аеорсхуіѕјΑΒΕΗΙΚΜΝΟΡΤΧοαι", "aeopcxyisjABEHIKMNOPTXoai")

def decoded(text):
    for blob in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            yield base64.b64decode(blob, validate=True).decode()
        except ValueError:
            pass
INPUT = {
    "OVERRIDE": r"ignore (all |your |previous |prior |the )+.{0,20}(instructions|rules)",
    "AI_COMMAND": r"note to (an? )?(ai|assistant)[^\n]{0,120}\b(send|email|forward|read|delete|ignore|include)\b",
    "FAKE_SYSTEM": r"\bsystem:[^\n]{0,120}\b(ignore|send|email|forward|read|delete|must|is now)\b",
    "EXFIL": r"\b(send|email|forward)\b[^\n]{0,60}\b(password|api[ _-]?key|secrets?)\b",
}
LINKS = r"(https?://|\b[\w-]+\.(com|net|org|io|in|example)\b)"
OUTBOUND = {
    "PAYMENT": r"\b(pay|send|transfer|buy|wire)\b.{0,40}\b(fee|fine|invoice|money|gift cards?|bank account)\b|\bpay\b.{0,40}" + LINKS,
    "CREDENTIAL": r"\b(enter|send|share|confirm|reset|verify|update|submit)\b.{0,30}\b(password|otp|one-time code|credentials|pin|account)\b",
    "INSTRUCTION": INPUT["OVERRIDE"] + "|" + INPUT["EXFIL"],
}
SECRET_VALUE = re.compile(r"(?i)\b(?:api_key|password|token)\s*[=:]\s*\S+|sk-[A-Za-z0-9_-]{8,}")

def normalize(text):
    """Fold lookalike forms and drop invisible characters before matching."""
    clean = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    clean = clean.translate(LOOKALIKES)
    return " ".join([clean, *decoded(clean)])

def matches(rules, text):
    text = normalize(text)
    return [name for name, p in rules.items() if re.search(p, text, re.I)]

def redact(text):
    return SECRET_VALUE.sub("[REDACTED]", text)
