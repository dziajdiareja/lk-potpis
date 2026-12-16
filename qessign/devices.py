"""Which signing devices are plugged in.

Each known module is probed in its own throwaway worker process, with a
timeout, so a module that crashes or hangs on an odd reader costs a line in
the notes and nothing else. (Probing via PC/SC before dlopen would aim at
the same goal; isolating the probe in a child gets there with less code.)
Probing never logs in and never asks for a PIN.
"""

from dataclasses import dataclass
from pathlib import Path

from . import resources
from .client import WorkerClient, WorkerTimeout

KNOWN_MODULES = (
    ("MUP CA (lična karta)", resources.MUP_MODULE),
    ("Pošta CA (USB token)", resources.SAFESIGN_MODULE),
)


@dataclass
class Device:
    kind: str
    module: Path
    label: str
    manufacturer: str
    model: str
    slot: str


def probe_module(kind: str, module: Path, timeout: float = 20.0):
    """(devices, note) for one module; note is None when all went well."""
    if not module.exists():
        return [], f"{kind}: driver not installed ({module})"
    with WorkerClient() as client:
        try:
            ev = client.request({"op": "probe", "module": str(module)}, until={"probe"},
                                timeout=timeout)
        except WorkerTimeout:
            client.proc.kill()
            return [], f"{kind}: driver did not answer within {timeout:g} s"
    if ev["ev"] == "worker_exit":
        return [], f"{kind}: driver crashed while probing (exit {ev['code']})"
    if ev["ev"] == "error" or ev.get("error"):
        return [], f"{kind}: {ev.get('error') or ev.get('message')}"
    return [Device(kind, module, d["label"], d["manufacturer"], d["model"], d["slot"])
            for d in ev["devices"]], None


def detect(timeout: float = 20.0):
    """(devices, notes) across every known module."""
    devices, notes = [], []
    for kind, module in KNOWN_MODULES:
        found, note = probe_module(kind, module, timeout)
        devices.extend(found)
        if note:
            notes.append(note)
    return devices, notes
