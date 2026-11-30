"""Command-line entry point: `bin/bcic <command> ...`.

Only the help text exists in B0. Each command is wired up in the block that builds it
(docs/PLAN.md); until then it says so and exits with EXIT_NOT_BUILT.
"""

from __future__ import annotations

import sys

# Exit codes from docs/SPEC.md, plus two for the command line itself.
EXIT_GREEN = 0
EXIT_AMBER = 1
EXIT_RED = 2
EXIT_COULD_NOT_ANALYSE = 3
EXIT_USAGE = 64
EXIT_NOT_BUILT = 69

# Command list from docs/SPEC.md: (usage, needs root, what it does, block that builds it).
COMMANDS: list[tuple[str, str, str, str]] = [
    ("check [--plain|--expert|--json]", "yes",
     "Capture to a temporary bundle, analyse it, print the result", "B2"),
    ("capture -o DIR [--redact]", "yes",
     "Copy the read-only evidence into a bundle", "B2"),
    ("analyse BUNDLE [--plain|--expert|--json] [-o FILE]", "no",
     "Analyse a bundle or a quick-capture tarball", "B1"),
    ("report BUNDLE -o FILE.html", "no",
     "Single-file HTML report: the app's interface with the data inlined", "B3"),
    ("app [REPORT.json]", "no",
     "Desktop window; defaults to the latest boot's report", "B3"),
    ("notify", "no",
     "Desktop notification with the latest verdict", "B3"),
    ("history list|diff|verify", "no",
     "Per-boot history, event-level differences, hash-chain verification", "B5"),
    ("predict BUNDLE --update FILE", "no",
     "Predict PCR 7 and its consequences if an update file were applied", "B6"),
    ("fleet REPORT...", "no",
     "One table across many machines' reports", "B7"),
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
        f"            {EXIT_USAGE} bad command line, {EXIT_NOT_BUILT} command not built yet.",
        "--json output validates against schema/report.schema.json.",
    ]
    return "\n".join(lines)


def analyse_cmd(args: list[str]) -> int:
    """bcic analyse BUNDLE [--plain|--expert|--json] [-o FILE]"""
    import argparse

    from bcic.report import analyse
    from bcic.views import expert, json, plain

    p = argparse.ArgumentParser(prog="bcic analyse", description="Analyse a bundle or a quick-capture tarball.")
    p.add_argument("bundle")
    view = p.add_mutually_exclusive_group()
    view.add_argument("--plain", dest="view", action="store_const", const="plain")
    view.add_argument("--expert", dest="view", action="store_const", const="expert")
    view.add_argument("--json", dest="view", action="store_const", const="json")
    p.add_argument("-o", dest="output", help="write to FILE instead of the terminal")
    try:
        opts = p.parse_args(args)
    except SystemExit as exc:
        return EXIT_GREEN if exc.code == 0 else EXIT_USAGE
    report, code = analyse(opts.bundle)
    text = {"plain": plain, "expert": expert, "json": json}[opts.view or "plain"].render(report)
    if opts.output:
        with open(opts.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return code


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help", "help"):
        print(help_text())
        return EXIT_GREEN if args else EXIT_USAGE

    name = args[0]
    if name == "analyse":
        return analyse_cmd(args[1:])
    for usage, _root, _what, block in COMMANDS:
        if usage.split()[0] == name:
            print(f"bcic {name}: not built yet (block {block} in docs/PLAN.md).", file=sys.stderr)
            return EXIT_NOT_BUILT

    print(f"bcic: unknown command '{name}'. Run 'bcic --help'.", file=sys.stderr)
    return EXIT_USAGE
