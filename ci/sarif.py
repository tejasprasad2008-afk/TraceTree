"""Build SARIF 2.1.0 from gate results and aggregate it for GitHub code scanning.

``twig mcp`` does not emit SARIF itself (only the strace-based ``analyze`` path
does, and the gate does not hold that command's internal trace data).  So the
gate synthesises a SARIF *run* per target from the authoritative verdict (the
engine exit code) plus the JSON report's threat list, then merges every run
into one file that ``github/codeql-action/upload-sarif`` can consume.

Verdict -> SARIF level:
    MALICIOUS     -> error
    NEEDS_REVIEW  -> warning
    CLEAN         -> note
    ERROR         -> warning (engine failure, surfaced but not a vuln)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

from ci.verdict import TargetResult, Verdict

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
DRIVER_NAME = "TraceTree"
DRIVER_URI = "https://github.com/tejasprasad/TraceTree"

_LEVEL = {
    Verdict.MALICIOUS: "error",
    Verdict.NEEDS_REVIEW: "warning",
    Verdict.CLEAN: "note",
    Verdict.ERROR: "warning",
}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower() or "finding"


def _artifact_uri(result: TargetResult) -> str:
    """A stable relative path for the dependency, so code scanning can anchor it."""
    return f"dependencies/{result.ecosystem}/{result.target}"


def build_run(result: TargetResult) -> Dict[str, Any]:
    """Build one SARIF run for a single detonated target."""
    rules: List[Dict[str, Any]] = []
    rule_ids: set[str] = set()
    results: List[Dict[str, Any]] = []
    uri = _artifact_uri(result)

    def _location() -> List[Dict[str, Any]]:
        return [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [
                    {"name": result.target, "kind": "package", "fullyQualifiedName": result.spec}
                ],
            }
        ]

    def _add_rule(rid: str, name: str, desc: str) -> None:
        if rid in rule_ids:
            return
        rule_ids.add(rid)
        rules.append(
            {
                "id": rid,
                "name": name,
                "shortDescription": {"text": desc[:120]},
                "fullDescription": {"text": desc},
                "defaultConfiguration": {"level": _LEVEL[result.verdict]},
            }
        )

    # One result per engine threat detection.
    for threat in result.threats:
        category = str(
            threat.get("category") or threat.get("type") or threat.get("name") or "behavior"
        )
        rid = f"tracetree/{_slug(category)}"
        detail = str(
            threat.get("description") or threat.get("detail") or threat.get("message") or category
        )
        severity = str(threat.get("severity") or "").lower()
        level = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
        }.get(severity, _LEVEL[result.verdict])
        _add_rule(rid, category, detail)
        results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {"text": f"[{result.spec}] {category}: {detail}"},
                "locations": _location(),
                "partialFingerprints": {"tracetree/target": result.spec, "tracetree/rule": rid},
            }
        )

    # Always emit one verdict-summary result so a CLEAN or verdict-only target
    # still shows up with provenance.
    verdict_rid = "tracetree/verdict"
    _add_rule(
        verdict_rid,
        "detonation-verdict",
        "TraceTree runtime detonation verdict for a dependency.",
    )
    risk = f" (risk={result.risk_score})" if result.risk_score else ""
    msg = f"[{result.spec}] detonation verdict: {result.verdict.value}{risk}"
    if result.error:
        msg += f" — {result.error}"
    results.append(
        {
            "ruleId": verdict_rid,
            "level": _LEVEL[result.verdict],
            "message": {"text": msg},
            "locations": _location(),
            "partialFingerprints": {"tracetree/target": result.spec, "tracetree/rule": verdict_rid},
        }
    )

    return {
        "tool": {
            "driver": {
                "name": DRIVER_NAME,
                "informationUri": DRIVER_URI,
                "rules": rules,
            }
        },
        # Every run shares the driver name "TraceTree"; without a distinct
        # automationDetails.id GitHub code-scanning rejects same-tool+category
        # runs and the whole upload is lost.  The trailing slash keeps a scoped
        # npm name ("@scope/pkg") from being read as id/category segments.
        "automationDetails": {"id": f"tracetree/{result.ecosystem}/{result.target}/"},
        "properties": {
            "target": result.spec,
            "verdict": result.verdict.value,
            "exitCode": result.exit_code,
            "riskScore": result.risk_score,
        },
        "results": results,
    }


def aggregate(results: List[TargetResult]) -> Dict[str, Any]:
    """Merge every target into a single multi-run SARIF document."""
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [build_run(r) for r in results],
    }


def write_sarif(results: List[TargetResult], output_path: str | Path) -> str:
    """Write the aggregated SARIF to disk and return the JSON string."""
    doc = aggregate(results)
    text = json.dumps(doc, indent=2, default=str)
    p = Path(output_path)
    if p.parent and str(p.parent):
        p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return text
