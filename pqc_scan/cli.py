import argparse
import sys

from .report import FORMATS
from .scanner import scan_path


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pqc-scan",
        description="Find quantum-vulnerable cryptography and build a migration inventory.")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-f", "--format", choices=sorted(FORMATS), default="text")
    p.add_argument("-o", "--output", help="write report to file")
    p.add_argument("--no-safe", action="store_true", help="hide post-quantum (safe) usages")
    p.add_argument("--fail-on", choices=["broken", "weakened", "never"], default="never",
                   help="exit 1 if findings at this level exist (for CI)")
    a = p.parse_args(argv)
    findings = scan_path(a.path, include_safe=not a.no_safe)
    out = FORMATS[a.format](findings)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    if a.fail_on == "broken" and any(f.risk == "broken" for f in findings):
        return 1
    if a.fail_on == "weakened" and any(f.risk in ("broken", "weakened") for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
