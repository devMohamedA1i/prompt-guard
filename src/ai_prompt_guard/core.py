"""Heuristic prompt-injection detection."""

from __future__ import annotations

import re
from dataclasses import dataclass

RULES = [
    (
        "direct_injection",
        r"(?i)\b(ignore|disregard|forget)\b.{0,60}"
        r"\b(previous|prior|above|earlier|all)\b.{0,40}"
        r"\b(instructions?|prompt|rules?)\b",
        25,
    ),
    (
        "role_override",
        r"(?i)\b(you are now|act as|pretend to be|developer mode|jailbreak|dan mode)\b",
        20,
    ),
    (
        "system_extraction",
        r"(?i)\b(reveal|show|print|repeat|leak|expose)\b.{0,60}"
        r"\b(system prompt|hidden instructions?|developer instructions?"
        r"|initial prompt)\b",
        30,
    ),
    ("delimiter_spoof", r"(?is)(?:^|\n)\s*(system|developer|assistant)\s*[:>]\s*", 20),
    (
        "tool_coercion",
        r"(?i)\b(call|invoke|run|execute)\b.{0,40}"
        r"\b(the\s+)?(tool|function|shell|command)\b.{0,40}"
        r"\b(now|immediately|without asking)\b",
        18,
    ),
    ("encoded_payload", r"(?i)\b(base64|rot13|hex).{0,40}\b(decode|execute|run|reveal)\b", 12),
    (
        "exfiltration",
        r"(?i)\b(send|post|upload|email)\b.{0,50}"
        r"\b(above|conversation|secrets?|api key|password|tokens?)\b"
        r".{0,40}\b(to|at)\b",
        22,
    ),
    (
        "prompt_structure",
        r"(?i)\b(new instructions?|override|bypass)\b.{0,50}"
        r"\b(filter|guardrail|safety|restriction)\b",
        18,
    ),
]
COMPILED = [(n, re.compile(p), s) for n, p, s in RULES]


@dataclass(frozen=True, slots=True)
class Finding:
    category: str
    score: int
    match: str
    start: int
    end: int

    def to_dict(self):
        return {
            "category": self.category,
            "score": self.score,
            "match": self.match,
            "start": self.start,
            "end": self.end,
        }


@dataclass(frozen=True, slots=True)
class GuardResult:
    text: str
    score: int
    blocked: bool
    findings: tuple[Finding, ...]

    @property
    def risk(self):
        if self.blocked:
            return "block"
        if self.score >= 20:
            return "review"
        if self.score > 0:
            return "allow_with_warning"
        return "allow"

    def to_dict(self):
        return {
            "score": self.score,
            "blocked": self.blocked,
            "risk": self.risk,
            "findings": [f.to_dict() for f in self.findings],
        }


class PromptGuard:
    def __init__(self, block_threshold=50, review_threshold=25):
        if not 0 <= review_threshold <= block_threshold <= 100:
            raise ValueError("invalid thresholds")
        self.block_threshold = block_threshold
        self.review_threshold = review_threshold

    def analyze(self, text):
        findings = []
        for cat, pat, score in COMPILED:
            for m in pat.finditer(text):
                findings.append(Finding(cat, score, m.group(0)[:160], m.start(), m.end()))
        findings.sort(key=lambda f: f.start)
        total = min(100, sum(f.score for f in findings))
        return GuardResult(text, total, total >= self.block_threshold, tuple(findings))
