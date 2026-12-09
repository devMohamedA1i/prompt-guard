"""Heuristic prompt-injection guard."""

from .app import PromptGuardMiddleware, create_app
from .core import Finding, GuardResult, PromptGuard

__version__ = "0.1.0"
__all__ = ["Finding", "GuardResult", "PromptGuard", "PromptGuardMiddleware", "create_app"]
