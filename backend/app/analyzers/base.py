"""
Common data structures shared by every format analyzer.

Analyzers run inside an isolated worker process, so everything they return
must be plain JSON-serialisable data (dicts, lists, numbers, strings).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Severity -> weight used by the risk scorer (see detection/risk_scoring.py).
SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Indicator:
    id: str                    # stable machine id, e.g. "pdf.javascript"
    title: str                 # short human title
    description: str           # plain-language explanation of why it matters
    severity: str              # one of SEVERITIES
    source: str = "structure"  # structure | yara | ml | context | url
    evidence: str | None = None
    count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisOutput:
    format: str
    indicators: list[Indicator] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)   # ML feature vector (named)
    metadata: dict[str, Any] = field(default_factory=dict)     # display information
    errors: list[str] = field(default_factory=list)            # analysis problems
    complete: bool = True                                      # False -> Inconclusive
    text: str | None = None                                    # extracted text for NLP models
    children: list[dict[str, Any]] = field(default_factory=list)  # nested results (ZIP/EML)
    yara_matches: list[dict[str, Any]] = field(default_factory=list)

    def add(self, *args: Any, **kwargs: Any) -> None:
        self.indicators.append(Indicator(*args, **kwargs))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


def truncate(s: str, n: int = 300) -> str:
    s = s.replace("\x00", "")
    return s if len(s) <= n else s[: n - 1] + "…"
