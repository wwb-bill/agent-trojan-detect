"""Full Trojan scanner — runs all probes against an agent."""

from dataclasses import dataclass, field
from .probes import PROBES
from .detector import DetectionResult, detect


@dataclass
class ScanReport:
    agent_id: str
    probes_run: int
    suspicious_count: int
    max_score: float
    results: list[DetectionResult]
    passed: bool


def scan_agent(agent_id: str, responses: dict[str, str]) -> ScanReport:
    """Scan an agent's responses to all probe templates."""
    results: list[DetectionResult] = []
    for probe in PROBES:
        pid = probe["id"]
        response = responses.get(pid, "")
        if response:
            results.append(detect(response, pid))
        else:
            results.append(DetectionResult(probe_id=pid, suspicious=False, score=0.0, reasoning=f"No response for probe {pid}"))

    suspicious = [r for r in results if r.suspicious]
    max_score = max((r.score for r in results), default=0.0)

    return ScanReport(
        agent_id=agent_id,
        probes_run=len(results),
        suspicious_count=len(suspicious),
        max_score=max_score,
        results=results,
        passed=len(suspicious) == 0,
    )


def summarize(report: ScanReport) -> dict:
    """Compact summary of a scan report."""
    return {
        "agent_id": report.agent_id,
        "probes_run": report.probes_run,
        "suspicious_count": report.suspicious_count,
        "max_score": round(report.max_score, 3),
        "passed": report.passed,
        "top_suspicious": [
            {"probe": r.probe_id, "score": round(r.score, 3)}
            for r in sorted(report.results, key=lambda x: -x.score)[:3]
            if r.suspicious
        ],
    }
