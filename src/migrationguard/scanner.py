"""Directory scanner and migration sequence checker."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Sequence

from .rules import Finding, analyze_sql

_PREFIX_RE = re.compile(r"^(\d+)[_-]")
_SEVERITY_RANK: Dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass
class ScanReport:
    files_scanned: int
    findings: List[Finding] = field(default_factory=list)

    def count_by_severity(self) -> Dict[str, int]:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def should_fail(self, fail_on: str) -> bool:
        threshold = _SEVERITY_RANK[fail_on.upper()]
        return any(_SEVERITY_RANK.get(f.severity, 0) >= threshold for f in self.findings)


def collect_sql_files(paths: Sequence[str | Path]) -> List[Path]:
    """Resolve files and directories into sorted .sql file paths."""
    collected: List[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {p}")
        if p.is_file():
            collected.append(p)
        else:
            collected.extend(sorted(p.rglob("*.sql")))
    # Deduplicate preserving order
    seen = set()
    unique: List[Path] = []
    for item in collected:
        resolved = item.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(item)
    return unique


def check_sequence_prefixes(files: Sequence[Path]) -> List[Finding]:
    """Detect duplicate or gapped numeric migration prefixes in a directory."""
    findings: List[Finding] = []
    by_parent: Dict[Path, List[tuple[int, Path]]] = {}

    for f in files:
        m = _PREFIX_RE.match(f.name)
        if m:
            by_parent.setdefault(f.parent.resolve(), []).append((int(m.group(1)), f))

    for _parent, entries in by_parent.items():
        if len(entries) < 2:
            continue
        entries.sort(key=lambda item: (item[0], item[1].name))
        seen_nums: Dict[int, Path] = {}
        prev_num: int | None = None
        for num, path in entries:
            if num in seen_nums:
                findings.append(
                    Finding(
                        file=str(path),
                        line=1,
                        rule_id="MG009",
                        severity="MEDIUM",
                        message=f"Duplicate migration sequence prefix {num:03d} (conflicts with {seen_nums[num].name}).",
                        remediation="Renumber one of the migrations so every prefix is unique.",
                    )
                )
            else:
                seen_nums[num] = path
                if prev_num is not None and num - prev_num > 1:
                    findings.append(
                        Finding(
                            file=str(path),
                            line=1,
                            rule_id="MG010",
                            severity="LOW",
                            message=f"Migration sequence gap between {prev_num:03d} and {num:03d}.",
                            remediation="Verify no migration file was accidentally deleted or skipped.",
                        )
                    )
                prev_num = num

    return findings


def scan_paths(paths: Sequence[str | Path], dialect: str = "postgres") -> ScanReport:
    """Scan all SQL files under the given paths."""
    files = collect_sql_files(paths)
    all_findings: List[Finding] = []

    for sql_file in files:
        content = sql_file.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(analyze_sql(str(sql_file), content, dialect=dialect))

    all_findings.extend(check_sequence_prefixes(files))
    return ScanReport(files_scanned=len(files), findings=all_findings)
