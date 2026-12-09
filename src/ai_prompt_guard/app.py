"""FastAPI application and middleware for prompt guarding."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from .core import PromptGuard


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100000)


def create_app(guard=None):
    guard = guard or PromptGuard()
    app = FastAPI(title="ai-prompt-guard", version="0.1.0")

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/analyze")
    async def analyze(req: AnalyzeRequest):
        return guard.analyze(req.text).to_dict()

    return app


class PromptGuardMiddleware(BaseHTTPMiddleware):
    """Check JSON string fields in request bodies and reject blocked prompts."""

    def __init__(self, app, guard=None, paths=None):
        super().__init__(app)
        self.guard = guard or PromptGuard()
        self.paths = set(paths or {"/v1/chat/completions"})

    async def dispatch(self, request, call_next):
        if request.method != "POST" or request.url.path not in self.paths:
            return await call_next(request)
        try:
            payload = await request.json()
        except Exception:
            return await call_next(request)
        texts = []

        def walk(v):
            if isinstance(v, str):
                texts.append(v)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)

        walk(payload)
        for text in texts:
            result = self.guard.analyze(text)
            if result.blocked:
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": {
                            "type": "prompt_guard_blocked",
                            "message": "request blocked by prompt guard",
                            "score": result.score,
                            "findings": [f.to_dict() for f in result.findings],
                        }
                    },
                )
        return await call_next(request)
