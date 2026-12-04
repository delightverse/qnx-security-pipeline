"""Turn findings into an upgrade plan: per component, the smallest upgrade that
resolves the most findings, preferring fixes on the installed release branch."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .report import Finding

VersionKey = tuple[tuple[int, int, str], ...]


def version_key(v: str) -> VersionKey:
    """Order versions like 3.0.22 < 3.0.23, 10.4p1 < 10.6 < 10.6p2, 1.1.1zj < 1.1.1zk."""
    parts = re.findall(r"\d+|[a-z]+", v.lower().lstrip("*v"))
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in parts)


def _numbers(v: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", v)]


def pick_fix(installed: str, fixes: list[str]) -> str | None:
    """Smallest listed fix newer than installed, preferring the installed release branch."""
    cur = version_key(installed)
    newer = [f.lstrip("*") for f in fixes if version_key(f) > cur]
    if not newer:
        return None
    nums = _numbers(installed)
    for depth in (2, 1):  # same minor branch first, then same major
        same = [f for f in newer if _numbers(f)[:depth] == nums[:depth]]
        if same:
            return min(same, key=version_key)
    return min(newer, key=version_key)


@dataclass
class Upgrade:
    component: str
    installed: str
    target: str
    resolves: list[Finding] = field(default_factory=list)
    unresolved: list[Finding] = field(default_factory=list)  # no fix listed

    @property
    def kev(self) -> int:
        return sum(f.kev for f in self.resolves)


def plan(findings: list[Finding]) -> list[Upgrade]:
    by_comp: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        by_comp.setdefault((f.component, f.installed), []).append(f)

    upgrades = []
    for (comp, installed), items in by_comp.items():
        picks = {f.id: pick_fix(installed, f.fixed_in) for f in items}
        targets = [p for p in picks.values() if p]
        if not targets:
            upgrades.append(Upgrade(comp, installed, "", [], items))
            continue
        target = max(targets, key=version_key)
        up = Upgrade(comp, installed, target)
        for f in items:
            (up.resolves if picks[f.id] else up.unresolved).append(f)
        upgrades.append(up)
    upgrades.sort(key=lambda u: (-u.kev, -len(u.resolves), u.component))
    return upgrades
