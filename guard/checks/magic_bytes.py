"""Виявляє підміну типу: файл називається .pdf, а всередині .exe (MZ) чи навпаки.

Маленький, але розширюваний список сигнатур. Якщо розширення невідоме —
перевірка пропускає файл (нехай інші шари вирішують).
"""
from __future__ import annotations

import os

from ..core import CheckResult, Payload, Verdict

# розширення -> можливі магічні префікси
SIGNATURES: dict[str, list[bytes]] = {
    ".pdf":  [b"%PDF-"],
    ".exe":  [b"MZ"],
    ".png":  [b"\x89PNG\r\n\x1a\n"],
    ".jpg":  [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".gif":  [b"GIF87a", b"GIF89a"],
    ".zip":  [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"],
    ".docx": [b"PK\x03\x04"],
    ".xlsx": [b"PK\x03\x04"],
    ".pptx": [b"PK\x03\x04"],
    ".gz":   [b"\x1f\x8b"],
    ".7z":   [b"7z\xbc\xaf\x27\x1c"],
    ".rar":  [b"Rar!\x1a\x07"],
}


def _detect(head: bytes) -> str | None:
    """Спробувати вгадати реальний тип за префіксом."""
    for ext, sigs in SIGNATURES.items():
        if any(head.startswith(s) for s in sigs):
            return ext
    return None


class MagicBytesCheck:
    name = "magic_bytes"

    def applies_to(self, payload: Payload) -> bool:
        return bool(payload.filename) and bool(payload.file_bytes)

    def run(self, payload: Payload) -> CheckResult:
        assert payload.filename is not None and payload.file_bytes is not None
        ext = os.path.splitext(payload.filename)[1].lower()
        head = payload.file_bytes[:16]
        detected = _detect(head)
        expected = SIGNATURES.get(ext)

        if expected is None:
            # розширення нам не відоме — не блокуємо
            return CheckResult(
                self.name,
                Verdict.ALLOW,
                details={"declared": ext, "detected": detected, "note": "extension not tracked"},
            )

        if any(head.startswith(s) for s in expected):
            return CheckResult(
                self.name,
                Verdict.ALLOW,
                details={"declared": ext, "detected": detected},
            )

        return CheckResult(
            self.name,
            Verdict.BLOCK,
            reason=(
                f"розширення {ext} не збігається з вмістом "
                f"(виявлено: {detected or 'невідомо'})"
            ),
            details={
                "declared": ext,
                "detected": detected,
                "head_hex": head.hex(),
            },
        )
