"""CLI for ai-prompt-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from . import __version__
from .app import PromptGuardMiddleware, create_app
from .core import PromptGuard


def build_parser():
    p = argparse.ArgumentParser(
        prog="ai-prompt-guard",
        description="Detect prompt injection and system-prompt extraction attempts.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze", help="analyze text from a file or stdin")
    a.add_argument("input", nargs="?", default="-", help="text file, or - for stdin")
    a.add_argument("--block-threshold", type=int, default=50)
    a.add_argument("--review-threshold", type=int, default=25)
    a.add_argument("--json", action="store_true", help="emit JSON")
    s = sub.add_parser("serve", help="run the FastAPI service")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--block-threshold", type=int, default=50)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "analyze":
            text = (
                sys.stdin.read()
                if args.input == "-"
                else Path(args.input).read_text(encoding="utf-8")
            )
            result = PromptGuard(args.block_threshold, args.review_threshold).analyze(text)
            if args.json:
                print(json.dumps(result.to_dict(), indent=2))
            else:
                print(f"score={result.score} risk={result.risk} blocked={result.blocked}")
                for f in result.findings:
                    print(f"- {f.category}: {f.match!r}")
            return 2 if result.blocked else 0
        app = PromptGuardMiddleware(create_app(), PromptGuard(args.block_threshold))
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
