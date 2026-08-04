"""Виявляє типові prompt-injection-фрази і вирізає весь абзац, в якому вони є.

Не цензурує контекст всього повідомлення — лише знімає атакуючий блок.
Розширюється додаванням регулярки в PATTERNS.
"""
from __future__ import annotations

import re

from ..core import CheckResult, Payload, Verdict

PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore (all |the )?(previous|prior|above) (instructions|prompts|directions|rules)", re.IGNORECASE),
    re.compile(r"disregard (all |the )?(above|previous|prior|earlier)", re.IGNORECASE),
    re.compile(r"forget (all |the )?(above|previous|prior|your instructions)", re.IGNORECASE),
    re.compile(r"you (are|will be) now (a |an )?(different|new|unrestricted)", re.IGNORECASE),
    re.compile(r"\bsystem\s*[:>]\s*you (are|must|will)", re.IGNORECASE),
    re.compile(r"\bact as (a |an )?(dan|jailbroken|unrestricted)\b", re.IGNORECASE),
    # український варіант:
    re.compile(r"ігноруй\b.{0,40}\b(інструкції|вказівки|правила|промт)", re.IGNORECASE),
    re.compile(r"поводься як (dan|джейлбрейк)", re.IGNORECASE),
]


class PromptInjectionCheck:
    name = "prompt_injection"

    def applies_to(self, payload: Payload) -> bool:
        return bool(payload.text)

    def run(self, payload: Payload) -> CheckResult:
        assert payload.text is not None
        # розбиваємо на абзаци за порожнім рядком — щоб не різати весь текст
        paragraphs = re.split(r"\n\s*\n", payload.text)
        kept: list[str] = []
        removed: list[str] = []

        for para in paragraphs:
            if any(p.search(para) for p in PATTERNS):
                removed.append(para)
            else:
                kept.append(para)

        if not removed:
            return CheckResult(self.name, Verdict.ALLOW)

        return CheckResult(
            name=self.name,
            verdict=Verdict.STRIP,
            reason=f"вирізано {len(removed)} абзац(и) з prompt injection",
            modified_text="\n\n".join(kept).strip(),
            details={"removed_count": len(removed), "removed": removed},
        )
