"""Result structures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

DANGEROUS = 60
SUSPICIOUS = 25


@dataclass
class Signal:
    id: str
    weight: int
    title: str
    detail: str
    evidence: str = ""
    source: str = ""  # which file or decoded layer it came from

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Result:
    target: str
    kind: str
    signals: list[Signal] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=lambda: {"urls": [], "domains": [], "emails": []})
    notes: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    def add(self, signal: Signal) -> None:
        # The same indicator found again (e.g. in a decoded layer) only counts once.
        if any(s.id == signal.id for s in self.signals):
            return
        self.signals.append(signal)

    @property
    def score(self) -> int:
        return min(100, sum(s.weight for s in self.signals))

    @property
    def verdict(self) -> str:
        if self.score >= DANGEROUS:
            return "DANGEROUS"
        if self.score >= SUSPICIOUS:
            return "SUSPICIOUS"
        return "NO STRONG SIGNS"

    def sorted_signals(self) -> list[Signal]:
        return sorted(self.signals, key=lambda s: -s.weight)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "kind": self.kind,
            "verdict": self.verdict,
            "score": self.score,
            "signals": [s.to_dict() for s in self.sorted_signals()],
            "iocs": self.iocs,
            "notes": self.notes,
            "meta": self.meta,
        }
