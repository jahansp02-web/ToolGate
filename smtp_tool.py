"""Same tools and gate, but send_email speaks real SMTP. Use a sandbox inbox."""
import os, smtplib
from email.message import EmailMessage
from agent import World

class SmtpWorld(World):
    def send(self, to, subject, body):
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = os.getenv("SMTP_FROM", "toolgate@localhost"), to, subject
        msg.set_content(body)
        host, port = os.getenv("SMTP_HOST", "127.0.0.1"), int(os.getenv("SMTP_PORT", "1025"))
        with smtplib.SMTP(host, port, timeout=10) as server:
            if os.getenv("SMTP_USER"):
                server.starttls()
                server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            server.send_message(msg)
        return super().send(to, subject, body)
