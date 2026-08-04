"""Базові типи й оркестратор пайплайну."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable


class Verdict(str, Enum):
    """Підсумок перевірки. Порядок строгості: ALLOW < MASK < STRIP < BLOCK."""
    ALLOW = "allow"   # все ок
    MASK = "mask"     # знайдена PII, замаскували
    STRIP = "strip"   # вирізали шматок (наприклад, абзац із prompt injection)
    BLOCK = "block"   # повністю відбили запит


_SEVERITY = {Verdict.ALLOW: 0, Verdict.MASK: 1, Verdict.STRIP: 2, Verdict.BLOCK: 3}


def worst(a: Verdict, b: Verdict) -> Verdict:
    return a if _SEVERITY[a] >= _SEVERITY[b] else b


@dataclass
class Payload:
    """Те, що ми перевіряємо. Поля опційні, перевірка сама вирішує що її стосується."""
    text: str | None = None
    filename: str | None = None
    file_bytes: bytes | None = None

    def with_text(self, new_text: str) -> "Payload":
        return Payload(text=new_text, filename=self.filename, file_bytes=self.file_bytes)


@dataclass
class CheckResult:
    name: str
    verdict: Verdict
    reason: str = ""
    modified_text: str | None = None  # для MASK / STRIP — підправлений текст
    details: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class Check(Protocol):
    """Інтерфейс перевірки. Щоб додати нову — реалізуй ці три речі."""
    name: str

    def applies_to(self, payload: Payload) -> bool: ...
    def run(self, payload: Payload) -> CheckResult: ...


class Pipeline:
    """Прокручує перевірки по черзі. BLOCK зупиняє пайплайн, MASK/STRIP правлять payload далі."""

    def __init__(self, checks: list[Check] | None = None) -> None:
        self.checks: list[Check] = list(checks or [])

    def register(self, check: Check) -> "Pipeline":
        self.checks.append(check)
        return self

    def run(self, payload: Payload) -> dict[str, Any]:
        results: list[CheckResult] = []
        current = payload
        overall = Verdict.ALLOW

        for check in self.checks:
            if not check.applies_to(current):
                continue

            r = check.run(current)
            results.append(r)
            overall = worst(overall, r.verdict)

            if r.verdict == Verdict.BLOCK:
                break

            if r.verdict in (Verdict.MASK, Verdict.STRIP) and r.modified_text is not None:
                current = current.with_text(r.modified_text)

        return {
            "verdict": overall.value,
            "sanitized_text": current.text,
            "checks": [
                {
                    "name": r.name,
                    "verdict": r.verdict.value,
                    "reason": r.reason,
                    "details": r.details,
                }
                for r in results
            ],
        }
