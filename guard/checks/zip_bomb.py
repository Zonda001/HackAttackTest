"""Виявляє zip-бомби — архіви з аномально високим коефіцієнтом стиснення
або величезним розпакованим розміром, що відкривається з маленького файла.

Не розпаковуємо вміст — читаємо лише метадані з central directory.
"""
from __future__ import annotations

import io
import zipfile

from ..core import CheckResult, Payload, Verdict


class ZipBombCheck:
    name = "zip_bomb"

    # пороги — підбираються під ваше навантаження
    MAX_RATIO = 100          # uncompressed / compressed
    MAX_UNCOMPRESSED = 100 * 1024 * 1024  # 100 MB
    MAX_ENTRIES = 10_000

    def applies_to(self, payload: Payload) -> bool:
        return bool(payload.file_bytes) and payload.file_bytes[:4] == b"PK\x03\x04"

    def run(self, payload: Payload) -> CheckResult:
        assert payload.file_bytes is not None
        try:
            with zipfile.ZipFile(io.BytesIO(payload.file_bytes)) as z:
                infos = z.infolist()
                if len(infos) > self.MAX_ENTRIES:
                    return CheckResult(
                        self.name,
                        Verdict.BLOCK,
                        reason=f"забагато файлів в архіві: {len(infos)}",
                        details={"entries": len(infos)},
                    )

                uncompressed = sum(i.file_size for i in infos)
                compressed = sum(i.compress_size for i in infos) or 1
                ratio = uncompressed / compressed

                if uncompressed > self.MAX_UNCOMPRESSED:
                    return CheckResult(
                        self.name,
                        Verdict.BLOCK,
                        reason=f"розпакований розмір {uncompressed} перевищує ліміт",
                        details={"uncompressed": uncompressed, "compressed": compressed, "ratio": ratio},
                    )

                if ratio > self.MAX_RATIO:
                    return CheckResult(
                        self.name,
                        Verdict.BLOCK,
                        reason=f"підозрілий ratio стиснення {ratio:.1f}x",
                        details={"uncompressed": uncompressed, "compressed": compressed, "ratio": ratio},
                    )

                return CheckResult(
                    self.name,
                    Verdict.ALLOW,
                    details={"uncompressed": uncompressed, "compressed": compressed, "ratio": ratio},
                )
        except zipfile.BadZipFile:
            # битий архів — не наша проблема, далі по пайплайну
            return CheckResult(self.name, Verdict.ALLOW, details={"note": "bad zip"})
