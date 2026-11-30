"""File walking and matching."""
import os
from dataclasses import dataclass, asdict
from typing import Iterable, Iterator, List, Optional, Sequence

from .rules import RULES, Rule

DEFAULT_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java",
    ".kt", ".scala", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php",
    ".swift", ".m", ".sol", ".yaml", ".yml", ".toml", ".json", ".conf", ".cfg",
    ".ini", ".tf", ".pem", ".crt", ".sh", ".env.example",
}
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv",
             "__pycache__", "target", ".next", ".tox"}
MAX_BYTES = 2_000_000


@dataclass
class Finding:
    rule_id: str
    primitive: str
    family: str
    risk: str
    path: str
    line: int
    column: int
    snippet: str
    replacement: str

    def to_dict(self):
        return asdict(self)


def scan_text(text: str, path: str = "<string>",
              rules: Sequence[Rule] = RULES) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "pqc-scan: ignore" in line:
            continue
        for rule in rules:
            m = rule.pattern.search(line)
            if m:
                findings.append(Finding(
                    rule.id, rule.primitive, rule.family, rule.risk, path,
                    lineno, m.start() + 1, line.strip()[:200], rule.replacement))
    return findings


def iter_files(root: str, exts: Optional[Iterable[str]] = None) -> Iterator[str]:
    exts = set(exts) if exts else DEFAULT_EXTS
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if any(name.endswith(e) for e in exts):
                yield os.path.join(dirpath, name)


def scan_path(root: str, exts: Optional[Iterable[str]] = None,
              include_safe: bool = True) -> List[Finding]:
    out: List[Finding] = []
    for fp in iter_files(root, exts):
        try:
            if os.path.getsize(fp) > MAX_BYTES:
                continue
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        rel = os.path.relpath(fp, root) if os.path.isdir(root) else fp
        out.extend(scan_text(text, rel))
    if not include_safe:
        out = [f for f in out if f.risk != "safe"]
    return out
