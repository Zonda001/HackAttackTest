"""Спільні фікстури: HTTP-клієнт, конструктори тестових файлів."""
from __future__ import annotations

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from guard.api import create_app


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def make_zip(entries: dict[str, bytes]) -> bytes:
    """Зібрати zip із заданих файлів у пам'яті."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def make_zip_bomb(size_mb: int = 200) -> bytes:
    """zip із одного файла, забитого нулями — компресується в десятки разів."""
    payload = b"\x00" * (size_mb * 1024 * 1024)
    return make_zip({"bomb.bin": payload})
