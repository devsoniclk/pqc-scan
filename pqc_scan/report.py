"""Output formats: text table, JSON, SARIF 2.1.0, CycloneDX 1.6 CBOM."""
import json
import uuid
from collections import Counter
from typing import List

from .rules import RULES
from .scanner import Finding

RISK_ORDER = {"broken": 0, "weakened": 1, "safe": 2}


def summary(findings: List[Finding]) -> dict:
    by_risk = Counter(f.risk for f in findings)
    by_prim = Counter(f.primitive for f in findings if f.risk != "safe")
    total_risky = by_risk["broken"] + by_risk["weakened"]
    pq = by_risk["safe"]
    readiness = round(100 * pq / (pq + total_risky), 1) if (pq + total_risky) else 100.0
    return {"broken": by_risk["broken"], "weakened": by_risk["weakened"],
            "pq_safe": pq, "readiness_pct": readiness,
            "top_primitives": by_prim.most_common(5)}


def to_text(findings: List[Finding]) -> str:
    lines = []
    for f in sorted(findings, key=lambda f: (RISK_ORDER[f.risk], f.path, f.line)):
        tag = {"broken": "BROKEN ", "weakened": "WEAK   ", "safe": "PQ-SAFE"}[f.risk]
        lines.append(f"{tag} {f.rule_id} {f.path}:{f.line}:{f.column}  {f.primitive}")
        if f.risk != "safe":
            lines.append(f"         -> migrate to {f.replacement}")
    s = summary(findings)
    lines.append("")
    lines.append(f"{s['broken']} quantum-broken, {s['weakened']} weakened, "
                 f"{s['pq_safe']} post-quantum uses. PQ readiness: {s['readiness_pct']}%")
    return "\n".join(lines)


def to_json(findings: List[Finding]) -> str:
    return json.dumps({"summary": summary(findings),
                       "findings": [f.to_dict() for f in findings]}, indent=2)


def to_sarif(findings: List[Finding]) -> str:
    used = {f.rule_id for f in findings}
    rules = [{
        "id": r.id, "name": r.primitive.replace(" ", ""),
        "shortDescription": {"text": f"{r.primitive} ({r.risk} under quantum attack)"},
        "help": {"text": f"Migrate to {r.replacement}"},
        "defaultConfiguration": {"level": r.severity},
    } for r in RULES if r.id in used]
    sev = {r.id: r.severity for r in RULES}
    results = [{
        "ruleId": f.rule_id, "level": sev[f.rule_id],
        "message": {"text": f"{f.primitive} is {f.risk} by quantum attacks; migrate to {f.replacement}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.path},
            "region": {"startLine": f.line, "startColumn": f.column}}}],
    } for f in findings]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "pqc-scan", "version": "0.1.0",
                                         "informationUri": "https://github.com/devsoniclk/pqc-scan",
                                         "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2)


def to_cbom(findings: List[Finding]) -> str:
    """CycloneDX 1.6 Cryptographic Bill of Materials."""
    comps = {}
    for f in findings:
        c = comps.setdefault(f.primitive, {
            "type": "cryptographic-asset", "bom-ref": f"crypto:{f.rule_id}",
            "name": f.primitive,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                "primitive": f.family,
                "nistQuantumSecurityLevel": 0 if f.risk == "broken" else (1 if f.risk == "weakened" else 3)}},
            "evidence": {"occurrences": []}})
        c["evidence"]["occurrences"].append({"location": f.path, "line": f.line})
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "components": list(comps.values())}
    return json.dumps(doc, indent=2)


FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif, "cbom": to_cbom}
