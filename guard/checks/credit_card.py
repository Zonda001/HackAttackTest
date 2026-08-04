"""Виявляє номери карток (4 групи по 4) і маскує: ****-****-****-1234.

Використовуємо алгоритм Луна, щоб відсіювати випадкові 16-цифрові послідовності
(наприклад, серійні номери, ідентифікатори тощо).
"""
from __future__ import annotations

import re

from ..core import CheckResult, Payload, Verdict

# 4 групи по 4 цифри, розділені пробілом, дефісом або без розділювача.
_PATTERN = re.compile(r"\b(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})\b")


def _luhn_ok(digits: str) -> bool:
    """Класичний алгоритм Луна. На вхід — рядок із 16 цифр."""
    total = 0
    alt = False
    for ch in reversed(digits):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


class CreditCardCheck:
    name = "credit_card"

    def applies_to(self, payload: Payload) -> bool:
        return bool(payload.text)

    def run(self, payload: Payload) -> CheckResult:
        assert payload.text is not None
        hits: list[str] = []

        def _mask(match: re.Match[str]) -> str:
            digits = "".join(match.groups())
            if not _luhn_ok(digits):
                return match.group(0)  # не картка — лишаємо як було
            hits.append(digits)
            return f"****-****-****-{match.group(4)}"

        new_text = _PATTERN.sub(_mask, payload.text)

        if not hits:
            return CheckResult(self.name, Verdict.ALLOW)

        return CheckResult(
            name=self.name,
            verdict=Verdict.MASK,
            reason=f"знайдено {len(hits)} номер(и) карток",
            modified_text=new_text,
            details={"count": len(hits), "last4": [h[-4:] for h in hits]},
        )
