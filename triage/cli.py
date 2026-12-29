"""Command-line entrypoint for the triage crawler.

Examples
--------
    python -m triage --registry npm  --packages left-pad,axois,requsts --out candidates.json
    python -m triage --registry pypi --packages requsts,beautifulsoup --out cand.json
    python -m triage --pypi --packages-file seeds.txt

Read-only: fetches public registry metadata only, ranks suspects, writes a
JSON candidate list the detonation engine consumes. It never downloads or
executes package code.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from triage.engine import rank_candidates, score_package
from triage.fetchers import (
    DEFAULT_CACHE_DIR,
    DEFAULT_TIMEOUT,
    FetchError,
    RegistryClient,
    fetch_meta,
)
from triage.models import REGISTRY_NPM, REGISTRY_PYPI


def _collect_names(args: argparse.Namespace) -> list[str]:
    names: list[str] = []
    if args.packages:
        names.extend(p.strip() for p in args.packages.split(",") if p.strip())
    if args.packages_file:
        text = Path(args.packages_file).read_text("utf-8")
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                names.append(line)
    # De-duplicate, preserve order.
    seen: set[str] = set()
    out = []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m triage",
        description="Read-only registry triage: rank suspect packages for "
                    "detonation.",
    )
    p.add_argument("--registry", choices=[REGISTRY_NPM, REGISTRY_PYPI],
                   default=REGISTRY_NPM, help="Registry to query (default: npm).")
    p.add_argument("--pypi", action="store_true",
                   help="Shortcut for --registry pypi.")
    p.add_argument("--packages", default="",
                   help="Comma-separated package names.")
    p.add_argument("--packages-file",
                   help="File with one package name per line (# comments ok).")
    p.add_argument("--out", help="Write ranked JSON here (default: stdout).")
    p.add_argument("--include-zero", action="store_true",
                   help="Keep packages that tripped no signal (score 0).")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                   help="Per-request timeout in seconds.")
    p.add_argument("--no-cache", action="store_true",
                   help="Disable the on-disk metadata cache.")
    p.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR),
                   help="Metadata cache directory.")
    return p


def run(argv: Optional[Sequence[str]] = None,
        *, client: Optional[RegistryClient] = None) -> int:
    """Run the CLI. ``client`` is injectable for offline tests."""
    args = build_parser().parse_args(argv)
    registry = REGISTRY_PYPI if args.pypi else args.registry

    names = _collect_names(args)
    if not names:
        print("error: no packages given (use --packages or --packages-file)",
              file=sys.stderr)
        return 2

    if client is None:
        client = RegistryClient(
            timeout=args.timeout,
            cache_dir=None if args.no_cache else Path(args.cache_dir),
        )

    candidates = []
    errors: list[str] = []
    for name in names:
        try:
            meta = fetch_meta(name, registry, client)
        except FetchError as exc:
            errors.append(f"{name}: {exc}")
            continue
        candidates.append(score_package(meta))

    ranked = rank_candidates(candidates, include_zero=args.include_zero)
    payload = {
        "registry": registry,
        "scanned": len(names),
        "candidates": [c.to_dict() for c in ranked],
        "errors": errors,
    }
    text = json.dumps(payload, indent=2)

    if args.out:
        Path(args.out).write_text(text + "\n", "utf-8")
        print(f"wrote {len(ranked)} candidate(s) to {args.out} "
              f"({len(errors)} fetch error(s))", file=sys.stderr)
    else:
        print(text)

    return 0


def main() -> None:  # pragma: no cover - thin wrapper
    sys.exit(run())


if __name__ == "__main__":  # pragma: no cover
    main()
