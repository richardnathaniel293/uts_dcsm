import os
import json
import threading
from datetime import datetime
from urllib.parse import unquote

AUDIT_FILE = os.getenv("AUDIT_FILE", "../logs/audit.jsonl")

os.makedirs(os.path.dirname(AUDIT_FILE), exist_ok=True)
lock = threading.Lock()


def write(user, action, filename, decision, reason, result="", client=""):
    entry = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "user": user,
        "action": action,
        "file": filename,
        "decision": decision,
        "reason": reason,
        "result": result,
        "client": unquote(client),
    }
    line = json.dumps(entry, ensure_ascii=False)
    with lock:
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    print(f"[AUDIT] {line}")