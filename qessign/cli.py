"""Command-line front end: python -m qessign ...

  devices          list signing devices that are plugged in (no PIN)
  gui              open the desktop app (same as python -m qessign.gui)
  check PATH...    preflight: what each PDF is and whether it can be signed
  sign PATH...     preflight, then sign PDFs (files and/or folders) after one PIN

The PIN is typed once, not echoed, and sent to the signing process over a
pipe. A wrong PIN is never retried: three wrong attempts block the card.
"""

import argparse
import getpass
import logging
import signal
import sys
from pathlib import Path

from . import batch, devices, preflight, resources, stamp
from . import settings as settingsmod


def interactive() -> bool:
    """A person at a terminal. The PIN is only ever asked for there: piped
    in, it would sit in a script or shell history, and getpass would echo it."""
    return sys.stdin.isatty()


def die(msg: str, code: int = 2):
    print(f"\n  STOP  {msg}\n", file=sys.stderr)
    sys.exit(code)


def ok(msg):
    print(f"  OK    {msg}")


def info(msg):
    print(f"        {msg}")


PIN_TEXT = {
    "normal": "normal",
    "low": "LOW: some wrong attempts already used",
    "final_try": "FINAL TRY: one wrong PIN blocks the device",
    "locked": "LOCKED",
}


# --------------------------------------------------------------------------
def cmd_devices(args):
    found, notes = devices.detect()
    if not found:
        print("\nNo signing device found.")
    for d in found:
        print(f"\n  {d.kind}")
        info(f"{d.label}  ({d.manufacturer}, {d.model})")
        info(f"reader: {d.slot}")
        info(f"driver: {d.module}")
    for n in notes:
        print(f"\n  note: {n}")
    print()


def _pick_device(args):
    if args.module:
        return args.module
    found, notes = devices.detect()
    for n in notes:
        info(f"note: {n}")
    if not found:
        die("no signing device found. Insert the ID card or token and try again.")
    if len(found) > 1:
        for d in found:
            info(f"{d.kind}: {d.label} ({d.module})")
        die("more than one signing device is plugged in; choose one with --module")
    d = found[0]
    ok(f"device: {d.kind} — {d.label}")
    return str(d.module)


def _print_report(r: preflight.Report, verbose: bool):
    print(f"\n  [{r.label}]  {r.path.name}")
    if r.message:
        info(r.message)
    if r.advice and not r.signable:
        info(r.advice)
    elif r.advice and verbose:
        info(r.advice)
    for n in r.notes:
        info(f"napomena: {n}")
    if not verbose:
        return
    for sig in r.signatures:
        info(f"{sig.field}: {sig.verdict_text} — {sig.reason}")
        who = sig.signer or "?"
        info(f"    {who}, izdavalac {sig.issuer or '?'}, {sig.subfilter}"
             + (", ključ za AUTENTIFIKACIJU" if sig.auth_key else ""))
        for n in sig.notes:
            info(f"    napomena: {n}")


def cmd_check(args):
    srcs = batch.expand_inputs(args.paths, args.suffix)
    if not srcs:
        die("no PDF files found")
    reports = [preflight.check(p) for p in srcs]
    for r in reports:
        _print_report(r, verbose=True)
    signable = sum(r.signable for r in reports)
    print(f"\n  {signable} of {len(reports)} can be signed"
          + (f" ({sum(r.needs_ack for r in reports)} only after confirming)"
             if any(r.needs_ack for r in reports) else ""))
    snap = preflight.default_trust().snapshot
    if snap:
        print(f"  trust list snapshot: {snap}; revocation not checked (offline)")
    print()


def _preflight(jobs, args):
    """Check every file before any PIN. Blocks what cannot be signed, and
    asks once about files whose existing signatures do not hold and once
    about files signed with an authentication key."""
    print("\nChecking files...")
    reports = {}
    for j in jobs:
        r = reports[j.id] = preflight.check(j.src)
        j.expect = r.sha256
        if not r.signable:
            j.status, j.error, j.out = batch.BLOCKED, f"{r.label}: {r.message}", None
        if r.status != preflight.READY or r.warn:
            _print_report(r, verbose=False)
    _confirm(
        [j for j in jobs if j.status == batch.PENDING and reports[j.id].alarm],
        "carry a signature that is invalid, or the document was changed after it was "
        "signed. Ask the sender whether this is the version they signed.",
        args.accept_invalid_signatures, "--accept-invalid-signatures",
        "postojeći potpis ne važi; nije potvrđeno")
    _confirm(
        [j for j in jobs if j.status == batch.PENDING
         and reports[j.id].status == preflight.AUTH_SIGNED],
        "already carry a signature made with an authentication key, which is not a "
        "qualified signature. Usual practice is to send them back.",
        args.accept_auth_signed, "--accept-auth-signed", "potpisan AUTH ključem; nije potvrđeno")
    clean = sum(1 for j in jobs if reports[j.id].status == preflight.READY and not reports[j.id].warn)
    if clean:
        print(f"\n  [Spreman]  {clean} file(s)")
    return reports


def _confirm(group, what, accepted, flag, error):
    """Ask once for a group of files that need an explicit yes; those not
    confirmed are left out."""
    if not group:
        return
    print(f"\n  {len(group)} file(s) {what}")
    for j in group[:10]:
        info(str(j.src))
    if accepted:
        info(f"{flag} given: signing them anyway")
    elif interactive() and input("  Sign them anyway? Type DA to include them: ").strip() == "DA":
        pass
    else:
        for j in group:
            j.status, j.error, j.out = batch.SKIPPED, error, None
        info("left out")


def _settle_collisions(jobs, policy):
    clash = batch.collisions(jobs)
    if not clash:
        return
    if policy == "ask":
        print(f"\n  {len(clash)} output file(s) already exist or would collide:")
        for j in clash[:10]:
            info(str(j.out))
        if len(clash) > 10:
            info(f"... and {len(clash) - 10} more")
        if not interactive():
            die("pass --on-collision overwrite|rename|skip")
        answer = input("  [o]verwrite / [r]ename with _2 / [s]kip those / [a]bort? ").strip().lower()
        policy = {"o": "overwrite", "r": "rename", "s": "skip"}.get(answer[:1])
        if policy is None:
            die("aborted; nothing was signed")
    batch.apply_collision_policy(jobs, policy)


def _name_style(args) -> dict:
    """How the certificate's name is written on the stamp: the flags, else
    the app's saved choice. Never a typed name."""
    saved = settingsmod.load()
    return {"script": args.name_script or saved.name_script,
            "case": args.name_case or saved.name_case}


def cmd_sign(args):
    if not args.suffix:
        die("--suffix must not be empty: the signed file would take the original's name")
    if settingsmod.suffix_problem(args.suffix):
        die(f"--suffix {args.suffix!r} cannot be used in a file name")
    skipped = []
    srcs = batch.expand_inputs(args.paths, args.suffix, skipped)
    if skipped:
        info(f"{len(skipped)} file(s) in the folder end in {args.suffix!r} (already signed) "
             "and were left out; name such a file directly to sign it")
    if not srcs:
        die("no PDF files to sign")
    missing = [s for s in srcs if not s.is_file()]
    if missing:
        die(f"no such file: {missing[0]}")
    out_dir = Path(args.out_dir) if args.out_dir else None
    try:
        jobs = batch.plan(srcs, out_dir, args.suffix)
    except ValueError as e:
        die(str(e))
    _preflight(jobs, args)
    if not any(j.status == batch.PENDING for j in jobs):
        die("no file can be signed (see above); nothing to do", 1 if any(
            j.status == batch.BLOCKED for j in jobs) else 0)
    _settle_collisions(jobs, args.on_collision)
    todo = [j for j in jobs if j.status == batch.PENDING]
    if not todo:
        die("every file was skipped; nothing to sign", 0)

    # Everything that can refuse without a PIN refuses here, before one.
    font = Path(args.font) if args.font else resources.FONT
    if args.stamp:
        try:
            stamp.check_font(font)
            for j in todo:
                index, box = stamp.place(j.src, args.page, args.box)
                j.stamp = {"page": index, "box": list(box)}
        except stamp.StampError as e:
            die(str(e))

    left_out = len(jobs) - len(todo)
    print(f"\n{len(todo)} file(s) to sign" + (f", {left_out} left out" if left_out else ""))
    module = _pick_device(args)

    with batch.SigningSession(module, args.token_label,
                              Path(args.chain_dir) if args.chain_dir else None,
                              args.cert_id) as session:
        try:
            opened = session.open()
        except batch.SessionError as e:
            die(f"{e} [{e.code}]")
        tok = opened["token"]
        ok(f"token: {tok['label']} ({tok['manufacturer']}, {tok['model']})")
        state = opened["pin_state"]
        info(f"PIN state: {PIN_TEXT.get(state, state)}")
        cert = opened.get("cert")
        if cert:
            ok(f"signing certificate: {cert['cn']}")
            info(f"{cert['role']}, issued by {cert['issuer']}, valid to {cert['not_after'][:10]}")
            info("chain: signer -> " + " -> ".join(c["cn"] for c in opened["chain"]))
            if args.stamp:
                info(f"stamp shows: {stamp.styled_name(cert['cn'], **_name_style(args))}")

        confirm = False
        if state == "locked":
            die("the PIN is blocked; unblock it before signing")
        if state == "final_try":
            print("\n  The device reports FINAL TRY: one wrong PIN will block it.")
            if not interactive() or input("  Type DA to continue: ").strip() != "DA":
                die("stopped; no PIN attempt was made")
            confirm = True

        if not interactive():
            die("the PIN can only be typed in a terminal; stopped without a login attempt")
        try:
            pin = getpass.getpass("\n  PIN (not shown; empty = stop): ")
        except (EOFError, KeyboardInterrupt):
            pin = ""
        if not pin:
            die("no PIN entered; stopped without a login attempt", 1)
        try:
            logged = session.login(pin, confirm_final_try=confirm)
        except batch.SessionError as e:
            after = e.event.get("pin_state")
            die(f"{e} [{e.code}]"
                + (f"\n        PIN state now: {PIN_TEXT.get(after, after)}" if after else "")
                + "\n        NOT retrying: another wrong PIN would use up another attempt.", 1)
        finally:
            del pin
        ok("logged in")
        if not cert:
            cert = logged["cert"]
            ok(f"signing certificate: {cert['cn']}")
            if args.stamp:
                info(f"stamp shows: {stamp.styled_name(cert['cn'], **_name_style(args))}")

        total = len(todo)
        position = {j.id: n for n, j in enumerate(todo, 1)}

        def on_event(kind, job):
            tag = f"[{position[job.id]}/{total}] {job.src.name}"
            if kind == "progress":
                print(f"\n{tag}")
            elif kind == batch.SIGNED:
                ok(f"signed -> {job.out}")
                info(f"certificates embedded: {job.certs_embedded}")
                if job.stamp_dropped:
                    info("no visible stamp: the document is certified (DocMDP), and a new "
                         "visible field would mark the author's signature as modified")
            elif kind == batch.FAILED:
                print(f"  FAIL  {job.error}")

        def on_sigint(signum, frame):
            print("\n  Cancelling after the current file...", flush=True)
            session.cancel()

        previous = signal.signal(signal.SIGINT, on_sigint)
        try:
            meta = {"reason": args.reason, "location": args.location,
                    "contact": args.contact, "name_style": _name_style(args) if args.stamp else None}
            result = session.sign(jobs, meta={k: v for k, v in meta.items() if v},
                                  font=font if args.stamp else None, on_event=on_event)
        finally:
            signal.signal(signal.SIGINT, previous)

    print("\n" + "=" * 68)
    print(f"  {result['signed']} signed, {result['failed']} failed, "
          f"{result['not_attempted']} not attempted, {result['skipped']} skipped, "
          f"{result['blocked']} cannot be signed")
    if result["stop_reason"]:
        print(f"  stopped: {result['stop_reason']}")
    print("=" * 68)
    for j in jobs:
        if j.status == batch.FAILED:
            print(f"  failed         {j.src}  ({j.error})")
        elif j.status == batch.NOT_ATTEMPTED:
            print(f"  not attempted  {j.src}")
        elif j.status == batch.BLOCKED:
            print(f"  cannot sign    {j.src}  ({j.error})")
        elif j.status == batch.SKIPPED and j.error:
            print(f"  left out       {j.src}  ({j.error})")
    print()
    sys.exit(0 if result["failed"] == result["not_attempted"] == result["blocked"] == 0 else 1)


# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m qessign", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("devices", help="list signing devices (no PIN)")
    d.set_defaults(func=cmd_devices)

    g = sub.add_parser("gui", help="open the desktop app")
    g.set_defaults(func=lambda args: __import__("qessign.gui.app", fromlist=["main"]).main([sys.argv[0]]))

    c = sub.add_parser("check", help="preflight PDFs: can they be signed, and what do their "
                                     "existing signatures say (no PIN, offline)")
    c.add_argument("paths", nargs="+", help="PDF files and/or folders (not recursive)")
    c.add_argument("--suffix", default=resources.DEFAULT_SUFFIX, help=argparse.SUPPRESS)
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("sign", help="sign PDFs after one PIN")
    s.add_argument("paths", nargs="+", help="PDF files and/or folders (not recursive)")
    s.add_argument("--out-dir", help="put every output here (default: next to each input)")
    s.add_argument("--suffix", default=resources.DEFAULT_SUFFIX,
                   help=f"output name suffix (default: {resources.DEFAULT_SUFFIX})")
    s.add_argument("--on-collision", default="ask",
                   choices=["ask", "overwrite", "rename", "skip"],
                   help="when an output file exists (default: ask once)")
    s.add_argument("--accept-auth-signed", action="store_true",
                   help="also sign files that already carry a signature made with an "
                        "authentication key (otherwise asked, or left out)")
    s.add_argument("--accept-invalid-signatures", action="store_true",
                   help="also sign files whose existing signature is invalid or was followed "
                        "by changes (otherwise asked, or left out)")
    s.add_argument("--stamp", action="store_true", help="add a visible signature stamp")
    s.add_argument("--page", type=int, help="1-based page for the stamp (default: last)")
    s.add_argument("--box", type=stamp.parse_box,
                   help="stamp rectangle x1,y1,x2,y2 in pt, origin bottom-left "
                        "(default: 140x71 pt, bottom right)")
    s.add_argument("--name-script", choices=stamp.SCRIPTS,
                   help="the name on the stamp, always from the certificate: 'latin' writes "
                        "a Cyrillic name in Latin (default: the app's choice, else as in "
                        "the certificate)")
    s.add_argument("--name-case", choices=stamp.CASES,
                   help="capitals on the stamp name: as in the certificate, title or upper "
                        "(default: the app's choice, else as in the certificate)")
    s.add_argument("--reason", help="/Reason, shown in the stamp (default: none)")
    s.add_argument("--location", help="/Location (default: none)")
    s.add_argument("--contact", help="/ContactInfo (default: none)")
    s.add_argument("--module", help="PKCS#11 module path (default: detect)")
    s.add_argument("--token-label", help="only when several tokens share one module")
    s.add_argument("--cert-id", help="hex CKA_ID of the signing certificate "
                                     "(default: the one nonRepudiation certificate)")
    s.add_argument("--chain-dir", help=f"CA certificates (default: {resources.CERTS_DIR})")
    s.add_argument("--font", help=f"stamp font (default: {resources.FONT.name})")
    s.set_defaults(func=cmd_sign)

    args = ap.parse_args(argv)
    # pyHanko and pypdf log warnings that quote signers' full certificate
    # subjects (name and ID number); preflight reports what matters itself.
    for name in ("pyhanko", "pyhanko_certvalidator", "pypdf"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    try:
        sys.stdout.reconfigure(line_buffering=True)   # keep stdout and stderr in order
    except (AttributeError, ValueError):
        pass
    args.func(args)
