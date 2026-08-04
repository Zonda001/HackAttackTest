"""HTTP-обгортка над пайплайном.

POST /scan        — multipart: text (form) + file (опційно). Повертає вердикт + санітайзенний текст.
GET  /checks      — список зареєстрованих перевірок (для діагностики тестів).
GET  /healthz     — liveness.
"""
from __future__ import annotations

from typing import Optional

from fastapi import FastAPI, File, Form, UploadFile

from .checks import ALL_CHECKS
from guard.core import Payload, Pipeline


def create_app(pipeline: Pipeline | None = None) -> FastAPI:
    pipe = pipeline or Pipeline(ALL_CHECKS)
    app = FastAPI(title="Security Guard", version="0.1.0")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/checks")
    def list_checks() -> dict[str, list[str]]:
        return {"checks": [c.name for c in pipe.checks]}

    @app.post("/scan")
    async def scan(
        text: Optional[str] = Form(default=None),
        file: Optional[UploadFile] = File(default=None),
    ) -> dict:
        file_bytes = await file.read() if file is not None else None
        filename = file.filename if file is not None else None
        payload = Payload(text=text, filename=filename, file_bytes=file_bytes)
        return pipe.run(payload)

    return app


# Дефолтний застосунок для `uvicorn guard.api:app`
app = create_app()
