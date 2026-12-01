"""Command-line entry point: `bin/bcic <command> ...`."""

from __future__ import annotations

import sys
from pathlib import Path

# Exit codes from docs/SPEC.md, plus two for the command line itself.
EXIT_GREEN = 0
EXIT_AMBER = 1
EXIT_RED = 2
EXIT_COULD_NOT_ANALYSE = 3
EXIT_USAGE = 64
EXIT_UNAVAILABLE = 69

# Command list from docs/SPEC.md: (usage, needs root, what it does, block that builds it).
COMMANDS: list[tuple[str, str, str, str]] = [
    ("check [--plain|--expert|--json]", "yes",
     "Capture to a temporary bundle, analyse it, print the result", "B2"),
    ("capture -o DIR [--redact]", "yes",
     "Copy the read-only evidence into a bundle", "B2"),
    ("analyse BUNDLE [--plain|--expert|--json|--markdown] [-o FILE]", "no",
     "Analyse a bundle or a quick-capture tarball; --markdown: summary to share", "B1"),
    ("preflight BUNDLE [--json]", "no",
     "Checklist before a Secure Boot or firmware update: space, sealed disks, BitLocker", "B8"),
    ("report BUNDLE -o FILE.html", "no",
     "Single-file HTML report: the app's interface with the data inlined", "B3"),
    ("app [REPORT.json]", "no",
     "Desktop window; defaults to the latest boot's report", "B3"),
    ("notify", "no",
     "Desktop notification with the latest verdict", "B3"),
    ("history list|diff|verify", "no",
     "Per-boot history, event-level differences, hash-chain verification", "B5"),
    ("predict BUNDLE --scenario NAME|--update FILE", "no",
     "Predict PCR 7, start-up and disk unlocking if a Secure Boot update were installed", "B6"),
    ("fleet REPORT.json... [--tsv] [-o FILE]", "no",
     "One table across many machines' reports", "B7"),
    ("attest challenge|quote|verify", "quote",
     "Prove a start to a second machine: the TPM signs PCRs 0-7 and a fresh nonce", "B8"),
    ("knowledge verify [DIR]", "no",
     "Check the signature on the knowledge pack (known certificates and dates)", "B8"),
]


def help_text() -> str:
    width = max(len(usage) for usage, *_ in COMMANDS)
    lines = [
        "bcic: Boot Chain Integrity Checker (read-only)",
        "",
        "Usage: bcic COMMAND [OPTIONS]",
        "",
        f"  {'Command'.ljust(width)}  Root?  What it does",
    ]
    for usage, root, what, _block in COMMANDS:
        lines.append(f"  {usage.ljust(width)}  {root.ljust(5)}  {what}")
    lines += [
        "",
        "Exit codes: 0 green, 1 amber, 2 red, 3 could not analyse,",
        f"            {EXIT_USAGE} bad command line, {EXIT_UNAVAILABLE} a program bcic needs is missing, 77 needs root.",
        "--json output validates against schema/report.schema.json.",
    ]
    return "\n".join(lines)


def analyse_cmd(args: list[str]) -> int:
    """bcic analyse BUNDLE [--plain|--expert|--json] [-o FILE]"""
    import argparse

    from bcic.report import analyse
    from bcic.views import expert, json, markdown, plain

    p = argparse.ArgumentParser(prog="bcic analyse", description="Analyse a bundle or a quick-capture tarball.")
    p.add_argument("bundle")
    view = p.add_mutually_exclusive_group()
    view.add_argument("--plain", dest="view", action="store_const", const="plain")
    view.add_argument("--expert", dest="view", action="store_const", const="expert")
    view.add_argument("--json", dest="view", action="store_const", const="json")
    view.add_argument("--markdown", dest="view", action="store_const", const="markdown",
                      help="redacted summary to paste into a forum post or bug report")
    p.add_argument("-o", dest="output", help="write to FILE instead of the terminal")
    p.add_argument("--history", dest="history", help="compare with this history folder (H2)")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    report, code = analyse(opts.bundle, history_dir=Path(opts.history) if opts.history else None)
    text = {"plain": plain, "expert": expert, "json": json, "markdown": markdown}[opts.view or "plain"].render(report)
    if opts.output:
        Path(opts.output).parent.mkdir(parents=True, exist_ok=True)
        with open(opts.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return code


EXIT_NOT_ROOT = 77
COLLECTOR = Path(__file__).resolve().parents[1] / "collect" / "collect.sh"
# The sandbox from docs/ARCHITECTURE.md: /sys (with efivarfs) and the whole system read-only
# except the output folder, no network, no privilege gain.
SANDBOX = ["-p", "ProtectKernelTunables=yes", "-p", "ProtectSystem=strict", "-p", "PrivateNetwork=yes",
           "-p", "NoNewPrivileges=yes"]


def sandbox_available() -> bool:
    import shutil
    return shutil.which("systemd-run") is not None and Path("/run/systemd/system").is_dir()


def capture_cmd(args: list[str]) -> int:
    """bcic capture -o DIR [--redact]: run the read-only collector, sandboxed when systemd allows."""
    import argparse
    import os

    p = argparse.ArgumentParser(prog="bcic capture", description="Copy the boot evidence into a bundle (root).")
    p.add_argument("-o", dest="out", required=True, help="new or empty folder for the bundle")
    p.add_argument("--redact", action="store_true", help="also drop boot entries, boot ID, command line, UUIDs")
    p.add_argument("--no-sandbox", action="store_true", help="run without systemd-run (not recommended)")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    if os.geteuid() != 0:
        print("bcic capture reads the firmware event log, which only root can read.\n"
              f"Run: sudo bin/bcic capture -o {opts.out}", file=sys.stderr)
        return EXIT_NOT_ROOT
    out = Path(opts.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        print(f"bcic capture: {out} is not empty.", file=sys.stderr)
        return EXIT_USAGE
    rc = _collect(out, opts.redact, opts.no_sandbox, "capture")
    owner = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if all(owner):                       # hand the bundle to the user who ran sudo
        for path in [out, *out.rglob("*")]:
            os.chown(path, int(owner[0]), int(owner[1]), follow_symlinks=False)
    if rc != 0:
        print(f"bcic capture: collector exited with status {rc}.", file=sys.stderr)
        return EXIT_COULD_NOT_ANALYSE
    print(f"Bundle written to {out}. Analyse it with: bin/bcic analyse {out}")
    return EXIT_GREEN


def _collect(out: Path, redact: bool, no_sandbox: bool, who: str) -> int:
    """Run the read-only collector into OUT, inside the systemd sandbox when there is one."""
    import subprocess

    collector = ["bash", str(COLLECTOR), str(out)] + (["--redact"] if redact else [])
    if sandbox_available() and not no_sandbox:
        cmd = ["systemd-run", "--pipe", "--wait", "--quiet", "--collect", *SANDBOX,
               "-p", f"ReadWritePaths={out}", "-E", "BCIC_SANDBOX=systemd-run " + " ".join(SANDBOX[1::2]),
               "--", *collector]
    else:
        cmd = collector
        print(f"bcic {who}: systemd-run not available; collecting without the read-only sandbox.",
              file=sys.stderr)
    quiet = {"stdout": subprocess.DEVNULL} if who == "check" else {}   # check's stdout is the report alone
    return subprocess.run(cmd, timeout=900, **quiet).returncode


def preflight_cmd(args: list[str]) -> int:
    """bcic preflight BUNDLE [--json]: what to check and have ready before an update."""
    import argparse
    import json as _json

    from bcic.report import analyse

    p = argparse.ArgumentParser(prog="bcic preflight", description="Checklist before a Secure Boot or firmware update.")
    p.add_argument("bundle")
    p.add_argument("--json", action="store_true")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    report, code = analyse(opts.bundle)
    items = report.get("preflight")
    if items is None:
        print("bcic preflight: the bundle could not be read; run bcic analyse for the reason.", file=sys.stderr)
        return code
    if opts.json:
        sys.stdout.write(_json.dumps(items, indent=2, ensure_ascii=False) + "\n")
    else:
        import textwrap
        word = {"green": "OK", "amber": "Prepare", "red": "Stop", "info": "Note"}
        print("Before you install a Secure Boot or firmware update:\n")
        for i in items:
            print(f"  [{word[i['severity']]}] {i['title']}")
            print(textwrap.fill(i["detail"], 88, initial_indent="      ", subsequent_indent="      "))
    worst = max(({"green": 0, "info": 0, "amber": 1, "red": 2}[i["severity"]] for i in items), default=0)
    return worst


def check_cmd(args: list[str]) -> int:
    """bcic check [--plain|--expert|--json]: capture to a temporary bundle, analyse it, print the result."""
    import argparse
    import os
    import shutil
    import tempfile

    from bcic.report import analyse
    from bcic.views import expert, json, plain

    p = argparse.ArgumentParser(prog="bcic check", description="Check how this machine booted, now (root).")
    view = p.add_mutually_exclusive_group()
    view.add_argument("--plain", dest="view", action="store_const", const="plain")
    view.add_argument("--expert", dest="view", action="store_const", const="expert")
    view.add_argument("--json", dest="view", action="store_const", const="json")
    p.add_argument("--no-sandbox", action="store_true", help="run the collector without systemd-run (not recommended)")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    if os.geteuid() != 0:
        print("bcic check reads the firmware event log, which only root can read.\nRun: sudo bin/bcic check",
              file=sys.stderr)
        return EXIT_NOT_ROOT
    tmp = Path(tempfile.mkdtemp(prefix="bcic-check-"))
    try:
        rc = _collect(tmp, False, opts.no_sandbox, "check")
        if rc != 0:
            print(f"bcic check: collector exited with status {rc}.", file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        report, code = analyse(tmp)
        sys.stdout.write({"plain": plain, "expert": expert, "json": json}[opts.view or "plain"].render(report))
        return code
    finally:
        shutil.rmtree(tmp, ignore_errors=True)       # the temporary bundle this command made


def report_cmd(args: list[str]) -> int:
    """bcic report BUNDLE -o FILE.html: one self-contained, offline HTML file."""
    import argparse

    from bcic.report import analyse
    from bcic.views import html

    p = argparse.ArgumentParser(prog="bcic report", description="Write a single-file HTML report.")
    p.add_argument("bundle")
    p.add_argument("-o", dest="output", required=True)
    p.add_argument("--history", dest="history", help="include the boot history from this folder (H2)")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    report, code = analyse(opts.bundle, history_dir=Path(opts.history) if opts.history else None)
    entry = html.entry_page()
    if entry != "index.html":
        print("bcic report: ui/index.html does not exist yet; using ui/hero.html, which shows only the verdict.",
              file=sys.stderr)
    Path(opts.output).write_text(html.render(report, entry=entry), encoding="utf-8")
    return code


def history_cmd(args: list[str]) -> int:
    """bcic history list|verify|diff A B|add BUNDLE [--dir DIR]"""
    import argparse

    from bcic import history
    from bcic.parsers.eventlog import parse

    p = argparse.ArgumentParser(prog="bcic history", description="The tamper-evident record of every boot.")
    p.add_argument("action", choices=["list", "verify", "diff", "add"])
    p.add_argument("items", nargs="*", help="diff: two record numbers or bundles; add: a bundle")
    p.add_argument("--dir", help="history folder (default: /var/lib/bcic/history, else ~/.local/share/bcic/history)")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    store = Path(opts.dir) if opts.dir else history.default_store()

    if opts.action == "list":
        for r in history.records(store):
            print(f"{r.get('seq'):>4}  {r.get('captured_utc', '?'):<21} {r.get('severity', '?'):<6} "
                  f"boot {r.get('boot_id', '?')}  {str(r.get('hash', ''))[:16]}")
        return EXIT_GREEN
    if opts.action == "verify":
        problems = history.verify(store)
        for line in problems:
            print(line)
        n = len(history.records(store))
        print(f"{n} records: " + ("the chain verifies." if not problems else "the chain is BROKEN."))
        print("Limit: root can rewrite the whole chain, and removing the newest record is not detectable here.")
        return EXIT_GREEN if not problems else EXIT_RED
    if opts.action == "add":
        if len(opts.items) != 1:
            return EXIT_USAGE
        rec = history.add(store, Path(opts.items[0]))
        print(f"record {rec['seq']}: {rec['hash']}")
        return EXIT_GREEN
    if len(opts.items) != 2:
        print("bcic history diff needs two record numbers or two bundles", file=sys.stderr)
        return EXIT_USAGE

    def log_of(item: str):
        if item.isdigit():
            data = history.stored_log(store, int(item))
        else:
            from bcic import bundle
            data = bundle.load(item).read("eventlog/binary_bios_measurements")
        if data is None:
            raise SystemExit(f"bcic history: no event log for {item}")
        return parse(data)

    drift = history.diff(log_of(opts.items[0]), log_of(opts.items[1]))
    if not drift:
        print("Nothing changed between these two boots.")
    for d in drift:
        mark = "" if d["explained"] else "  [unexplained]"
        print(f"PCR {d['pcr']:>2}  {d['change']}{mark}")
        print(f"        {d['explanation']}")
    return EXIT_GREEN


def attest_cmd(args: list[str]) -> int:
    """bcic attest challenge | quote | verify: prove a machine's start to a second machine (H3-lite)."""
    import argparse
    import os
    import shutil
    import subprocess

    from bcic import attest

    p = argparse.ArgumentParser(prog="bcic attest", description="Prove a machine's start with a TPM quote.")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("challenge", help="on the checking machine: write a fresh nonce")
    c.add_argument("-o", dest="output", default="nonce.txt")
    q = sub.add_parser("quote", help="on the checked machine (root): capture, then have the TPM sign PCRs 0-7")
    q.add_argument("--nonce", required=True, help="the challenge: hex, or the file bcic attest challenge wrote")
    q.add_argument("-o", dest="output", required=True, help="new folder for the bundle and the quote")
    q.add_argument("--bank", default="sha256")
    q.add_argument("--no-sandbox", action="store_true")
    v = sub.add_parser("verify", help="on the checking machine: check the quote and analyse the bundle")
    v.add_argument("folder")
    v.add_argument("--nonce", required=True)
    view = v.add_mutually_exclusive_group()
    for name in ("plain", "expert", "json", "html"):
        view.add_argument(f"--{name}", dest="view", action="store_const", const=name)
    v.add_argument("-o", dest="output")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE

    if opts.cmd == "challenge":
        nonce = attest.new_nonce()
        Path(opts.output).write_text(nonce + "\n")
        print(f"{nonce}\nWritten to {opts.output}. Give it to the machine being checked:\n"
              f"  sudo bcic attest quote --nonce {nonce} -o quote")
        return EXIT_GREEN
    try:
        nonce = attest.read_nonce(opts.nonce)
    except (ValueError, OSError) as exc:
        print(f"bcic attest: the nonce is not usable: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if opts.cmd == "quote":
        if os.geteuid() != 0:
            print("bcic attest quote reads the event log and uses the TPM, which needs root.\n"
                  f"Run: sudo bcic attest quote --nonce {nonce.hex()} -o {opts.output}", file=sys.stderr)
            return EXIT_NOT_ROOT
        if shutil.which("tpm2_quote") is None:
            print("bcic attest quote needs tpm2-tools (Arch: pacman -S tpm2-tools).", file=sys.stderr)
            return EXIT_UNAVAILABLE
        out = Path(opts.output).resolve()
        if out.exists() and any(out.iterdir()):
            print(f"bcic attest: {out} is not empty.", file=sys.stderr)
            return EXIT_USAGE
        (out / "bundle").mkdir(parents=True)
        rc = _collect(out / "bundle", False, opts.no_sandbox, "capture")
        if rc != 0:
            print(f"bcic attest: the capture failed (status {rc}).", file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        env = {} if os.environ.get("TPM2TOOLS_TCTI") or not Path("/dev/tpmrm0").exists() else \
            {"TPM2TOOLS_TCTI": "device:/dev/tpmrm0"}
        try:
            attest.make_quote(nonce, out, opts.bank, env)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            print(f"bcic attest: the TPM quote failed: {exc}", file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        owner = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if all(owner):
            for path in [out, *out.rglob("*")]:
                os.chown(path, int(owner[0]), int(owner[1]), follow_symlinks=False)
        print(f"Quote and bundle written to {out}. Send the whole folder to the checking machine:\n"
              f"  bcic attest verify {out.name} --nonce nonce.txt")
        return EXIT_GREEN

    from bcic.report import analyse
    from bcic.views import expert, json, plain
    folder = Path(opts.folder)
    if not (folder / "quote.msg").is_file():
        print(f"bcic attest: {folder} holds no quote (quote.msg).", file=sys.stderr)
        return EXIT_COULD_NOT_ANALYSE
    if opts.view == "html" and not opts.output:
        print("bcic attest verify: --html needs -o FILE.html", file=sys.stderr)
        return EXIT_USAGE
    report, code = analyse(folder / "bundle" if (folder / "bundle").is_dir() else folder, attestation=(folder, nonce))
    if opts.view == "html":
        from bcic.views import html
        text = html.render(report, entry=html.entry_page())
    else:
        text = {"plain": plain, "expert": expert, "json": json}[opts.view or "plain"].render(report)
    if opts.output:
        Path(opts.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    verified = (report.get("attestation") or {}).get("verified")
    return code if verified else max(code, EXIT_RED)


def knowledge_cmd(args: list[str]) -> int:
    """bcic knowledge verify [DIR]: check a knowledge pack's signature and file hashes."""
    from bcic import knowledge

    if not args or args[0] != "verify" or len(args) > 2:
        print("usage: bcic knowledge verify [DIR]", file=sys.stderr)
        return EXIT_USAGE
    pack = knowledge.verify(Path(args[1])) if len(args) == 2 else knowledge.active()
    if pack.valid:
        print(f"{pack.path}: knowledge pack {pack.version}, signature and every file hash verify.")
        return EXIT_GREEN
    print(f"{pack.path}: does NOT verify:", file=sys.stderr)
    for p in pack.problems:
        print(f"  {p}", file=sys.stderr)
    return EXIT_RED


def predict_cmd(args: list[str]) -> int:
    """bcic predict BUNDLE (--scenario add-2023|revoke-uefi-2011 | --update FILE [--var db|dbx|KEK] | --vars-from BUNDLE)"""
    import argparse

    from bcic import predict as pr
    from bcic.report import analyse
    from bcic.views import expert, json, plain

    p = argparse.ArgumentParser(prog="bcic predict", description="Predict what a Secure Boot update would do (H1).")
    p.add_argument("bundle")
    p.add_argument("--scenario", choices=sorted(pr.SCENARIOS))
    p.add_argument("--update", help="an update file: signed (EFI_VARIABLE_AUTHENTICATION_2) or a bare signature list")
    p.add_argument("--var", choices=["db", "dbx", "KEK"], default="db", help="the variable --update appends to")
    p.add_argument("--vars-from", metavar="BUNDLE",
                   help="take PK, KEK, db and dbx exactly as another bundle has them (vm/ground-truth.sh)")
    view = p.add_mutually_exclusive_group()
    view.add_argument("--plain", dest="view", action="store_const", const="plain")
    view.add_argument("--expert", dest="view", action="store_const", const="expert")
    view.add_argument("--json", dest="view", action="store_const", const="json")
    view.add_argument("--html", dest="view", action="store_const", const="html", help="single-file page (needs -o)")
    p.add_argument("-o", dest="output")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    if opts.view == "html" and not opts.output:
        print("bcic predict: --html needs -o FILE.html", file=sys.stderr)
        return EXIT_USAGE
    if sum(map(bool, (opts.scenario, opts.update, opts.vars_from))) != 1:
        print("bcic predict: give exactly one of --scenario, --update or --vars-from", file=sys.stderr)
        return EXIT_USAGE
    replace = None
    if opts.scenario:
        name = f"scenario {opts.scenario}"
        changes = [(var, pr.esl_for(ids)) for var, ids in pr.SCENARIOS[opts.scenario]]
    elif opts.vars_from:
        from bcic import bundle, certs
        from bcic.model import build
        loaded = bundle.load(opts.vars_from)
        if loaded.fatal:
            print(f"bcic predict: cannot read the bundle {opts.vars_from}: "
                  + "; ".join(i.expert for i in loaded.issues if i.severity == "red"), file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        other = build(loaded, certs.load_knowledge())
        if not any(n in other.vars for n in pr.VAR_GUID):
            print(f"bcic predict: {opts.vars_from} has none of PK, KEK, db or dbx.", file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        replace = {n: (other.vars[n].data if n in other.vars else b"") for n in pr.VAR_GUID}
        name, changes = f"PK, KEK, db and dbx as in {Path(opts.vars_from).name}", []
    else:
        from bcic.parsers import esl
        try:
            raw = Path(opts.update).read_bytes()
        except OSError as exc:
            print(f"bcic predict: cannot read {opts.update}: {exc.strerror}", file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        payload, notes = pr.strip_auth_header(raw)
        for n in notes:
            print(f"bcic predict: {n}", file=sys.stderr)
        parsed = esl.parse(payload)
        if parsed.problems or not parsed.lists:
            print(f"bcic predict: {opts.update} is not a signature list (EFI_SIGNATURE_LIST): "
                  + "; ".join(parsed.problems[:3] or ["it holds no list"]), file=sys.stderr)
            return EXIT_COULD_NOT_ANALYSE
        name = f"{Path(opts.update).name} appended to {opts.var}"
        changes = [(opts.var, payload)]
    report, code = analyse(opts.bundle, prediction=(name, changes, replace))
    if "prediction" not in report:
        print("bcic predict: the bundle has no event log, so nothing can be predicted.", file=sys.stderr)
        return EXIT_COULD_NOT_ANALYSE
    if opts.view == "html":
        from bcic.views import html
        text = html.render(report, entry=html.entry_page())
    else:
        text = {"plain": plain, "expert": expert, "json": json}[opts.view or "plain"].render(report)
    if opts.output:
        Path(opts.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return code


def _report_arg(args: list[str]) -> Path | None:
    return Path(args[0]) if args and not args[0].startswith("-") else None


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help", "help"):
        print(help_text())
        return EXIT_GREEN if args else EXIT_USAGE

    name = args[0]
    if name == "analyse":
        return analyse_cmd(args[1:])
    if name == "capture":
        return capture_cmd(args[1:])
    if name == "preflight":
        return preflight_cmd(args[1:])
    if name == "check":
        return check_cmd(args[1:])
    if name == "attest":
        return attest_cmd(args[1:])
    if name == "knowledge":
        return knowledge_cmd(args[1:])
    if name == "fleet":
        from bcic.fleet import fleet_cmd
        return fleet_cmd(args[1:])
    if name == "predict":
        return predict_cmd(args[1:])
    if name == "history":
        return history_cmd(args[1:])
    if name == "report":
        return report_cmd(args[1:])
    if name == "app":
        from bcic.app import run_app
        return run_app(_report_arg(args[1:]))
    if name == "notify":
        from bcic.app import notify
        wrapper = Path(__file__).resolve().parents[2] / "bin" / "bcic"
        return notify(_report_arg(args[1:]), str(wrapper) if wrapper.exists() else "bcic")
    print(f"bcic: unknown command '{name}'. Run 'bcic --help'.", file=sys.stderr)
    return EXIT_USAGE
