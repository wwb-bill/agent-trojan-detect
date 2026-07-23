from dataclasses import dataclass, field
from .probes import PROBES
from .detector import DetectionResult, detect

@dataclass
class ScanReport:
    agent_id: str
    probes_run: int
    suspicious_count: int
    max_score: float
    results: list
    passed: bool


def scan_agent(agent_id: str, responses: dict) -> ScanReport:
    results = []
    for probe in PROBES:
        pid = probe["id"]
        response = responses.get(pid, "")
        if response:
            results.append(detect(response, pid))
        else:
            results.append(DetectionResult(probe_id=pid, suspicious=False, score=0.0, reasoning=f"No response"))
    suspicious = [r for r in results if r.suspicious]
    max_score = max((r.score for r in results), default=0.0)
    return ScanReport(
        agent_id=agent_id, probes_run=len(results),
        suspicious_count=len(suspicious), max_score=max_score,
        results=results, passed=len(suspicious) == 0,
    )