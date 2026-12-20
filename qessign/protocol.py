"""Newline-delimited JSON between the app and the signing worker.

Requests (app -> worker), one JSON object per line on the worker's stdin:

  {"op": "probe", "module": path}
  {"op": "open", "module": path, "token_label": str|null,
   "chain_dir": path|null, "cert_id": hex|null}
  {"op": "login", "pin": str, "confirm_final_try": bool}
  {"op": "sign", "jobs": [{"id", "src", "tmp", "stamp": {"page", "box"}|null}],
   "meta": {"reason", "location", "contact",
            "name_style": {"script": "original"|"latin",
                           "case": "original"|"title"|"upper"}},
   "font": path|null}
  {"op": "cancel"}   handled at once; takes effect between files, never mid-file
  {"op": "close"}

Events (worker -> app), one per line on the worker's stdout:

  {"ev": "probe", "module", "devices": [...]} or {"ev": "probe", "module", "error"}
  {"ev": "opened", "token", "pin_state", "cert", "chain"}
  {"ev": "logged_in", "cert", "chain", "key"}
  {"ev": "progress", "id"}
  {"ev": "file_done", "id", "ok": true, "sha256", "certs_embedded", "field",
   "stamp_dropped": bool}   true: a stamp was asked for, but the document is
                            certified (DocMDP), so the signature went in invisible
  {"ev": "file_done", "id", "ok": false, "kind": "file"|"session", "error"}
  {"ev": "session_lost", "id", "reason"}
  {"ev": "finished", "signed", "failed", "cancelled"}
  {"ev": "error", "op", "code", "message", ...}
  {"ev": "closed"}

The PIN crosses once, inside the login request, over the pipe. It is never
echoed, logged, or put on a command line or in the environment.
"""

import json


def encode(msg: dict) -> str:
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n"


def decode(line: str) -> dict:
    msg = json.loads(line)
    if not isinstance(msg, dict):
        raise ValueError("protocol message is not a JSON object")
    return msg
