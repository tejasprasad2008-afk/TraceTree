# TraceTree Triage

Read-only registry **triage** layer. It sits *before* the detonation engine:
cheap metadata heuristics over public registries (npm, PyPI) that **rank which
packages are worth detonating**. Triage never decides maliciousness and never
downloads or executes package code — the detonation engine (`twig`) proves or
clears each candidate by behavior.

```
recent uploads / seed list
         │
         ▼
   triage (this package)   ← read-only metadata, 4 heuristics, ranking
         │  candidates.json (name + registry + version)
         ▼
   detonation engine (twig)  ← Docker --network none, behavior verdict
```

## Signals

Each signal is a pure scorer `(PackageMeta) -> Signal(hit, weight, reason)`.
A candidate's `score` is the sum of the weights of the signals that fired.

| id | weight | fires when |
|----|--------|-----------|
| `new_maintainer_spike` | 3.0 | first-published ≤ 30d ago **and** ≤ 3 versions **and** ≥ 1000 downloads/week — an unexplained spike for a package with no history. (Account age isn't in the free metadata, so "new/low-history maintainer" is approximated by package newness + sparse version history.) |
| `bait_keywords` | 2.5 | README/description/keywords contain bait (`free-api`, `unlimited`, `bypass`, `no-key`, `pro-unlocked`, `cracked`…) **and** the package has capability to abuse it: an executable entrypoint (stdio execution) **or** an outbound-network dependency (`axios`/`node-fetch`/`requests`/`httpx`…). |
| `readme_deps_mismatch` | 2.0 | README describes a trivial utility (date formatter, color picker, is-odd…) **but** the manifest pulls networking / filesystem / child-process libraries. |
| `typosquat` | 3.0 (dist 1) / 1.5 (dist 2) | package name is within Levenshtein distance ≤ 2 of a bundled top-popular name (and is not an exact match). |

Scorers take keyword-only tuning args (thresholds, weights) so they're easy to
recalibrate without editing logic.

## Usage

```bash
# npm
python -m triage --registry npm --packages left-pad,axois,requsts --out candidates.json
# PyPI
python -m triage --pypi --packages requsts,beautifulsop --out candidates.json
# from a seed file (one name per line, # comments allowed)
python -m triage --registry npm --packages-file seeds.txt
```

Flags: `--include-zero` (keep non-firing packages), `--timeout`, `--no-cache`,
`--cache-dir`. Fetch failures for individual packages are collected in the
output's `errors` list and never abort the run.

## Handoff format to the detonation engine

Output is a JSON object; `candidates` is the ranked list (highest score
first). Each candidate carries everything the engine needs plus an
analyst receipt:

```json
{
  "registry": "npm",
  "scanned": 3,
  "candidates": [
    {
      "name": "axois",
      "registry": "npm",
      "version": "1.0.2",
      "first_published": "2026-12-20T10:01:00+00:00",
      "downloads_last_week": 4200,
      "signals_hit": ["typosquat", "new_maintainer_spike"],
      "score": 6.0,
      "reasons": [
        "name 'axois' is edit-distance 1 from popular 'axios'",
        "published 9d ago with only 1 version(s) but 4200 downloads/week ..."
      ],
      "detonate_type": "npm",
      "detonate_cmd": "twig analyze axois@1.0.2 --type npm"
    }
  ],
  "errors": []
}
```

**The engine needs only `name` + `registry` + `version`.** Mapping to a
detonation command (the target is version-pinned when a version is known):

| triage `registry` | engine `--type` | command |
|-------------------|-----------------|---------|
| `npm`  | `npm` | `twig analyze <name>@<version> --type npm` |
| `pypi` | `pip` | `twig analyze <name>==<version> --type pip` |

`detonate_type` and `detonate_cmd` are precomputed convenience fields carrying
exactly this mapping. For an npm package that is specifically an **MCP
server**, prefer the MCP path instead: `twig mcp --npm <name>`.

A consumer iterates `candidates` top-down and runs `detonate_cmd`. **Read the
verdict from the engine's JSON/SARIF receipt, not from the exit code**: on the
default `strace` engine `twig analyze` does not map the verdict onto its exit
status, so a MALICIOUS analysis can still exit 0. A verdict-bearing exit code
(CLEAN=0 / MALICIOUS=1 / NEEDS_REVIEW=2) is produced only by `twig mcp`, or by
`twig analyze --engine ebpf --non-interactive`; otherwise parse the receipt's
`verdict` field.

## Guarantees

- **Read-only**: only HTTP GETs of public JSON metadata (`registry.npmjs.org`,
  `api.npmjs.org`, `pypi.org`, `pypistats.org`). No tarball/wheel download, no
  code execution.
- **Polite**: request timeout, on-disk cache (default 6h TTL), generic
  non-identifying User-Agent (no personal data in requests).
- **Deterministic & offline-testable**: scorers are pure; the HTTP session is
  injectable, so the full unit suite runs with mocked responses.
