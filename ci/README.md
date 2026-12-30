# TraceTree CI/CD Dependency Gate

A thin wrapper around the existing `twig` detonation engine that blocks a
malicious dependency on a pull request. The engine does the hard part
(runtime behavioral detonation in a locked-down Docker sandbox); this gate only
**orchestrates, decides, and reports**.

## What it does

1. Takes one or more targets — a package spec, a list file, or a dependency
   manifest.
2. Runs `twig mcp` on each target and reads its **3-state exit code**:
   `0 = CLEAN`, `1 = MALICIOUS`, `2 = NEEDS_REVIEW` (any other code = `ERROR`).
3. Collapses the per-target verdicts into one CI outcome.
4. Aggregates every target into a single **SARIF 2.1.0** file for the GitHub
   Security tab.

## Decision contract

| Condition                         | Default            | `--strict`         |
| --------------------------------- | ------------------ | ------------------ |
| any target **MALICIOUS**          | **FAIL** (exit 1)  | **FAIL**           |
| any target **ERROR**              | **FAIL** (exit 1)* | **FAIL***          |
| any target **NEEDS_REVIEW**       | warn (exit 0)      | **FAIL** (exit 1)  |
| all targets **CLEAN**             | pass (exit 0)      | pass               |

\* `--no-fail-on-error` downgrades engine errors to a warning.

The engine exit code is authoritative **for a completed analysis**, and the gate
requires evidence that the analysis completed: a JSON report containing
`ml_verdict` or `risk_score`. Without it, an exit code of `0`/`1`/`2` is treated
as `ERROR`, not as a verdict — because the engine also exits `1` on a
missing-path / failed sandbox (no report) and `2` on a usage error (no report),
and reading those as MALICIOUS / NEEDS_REVIEW would be wrong (the former would
even bypass `--no-fail-on-error`). The report otherwise only enriches the SARIF
with risk score and threat detections.

> An exit-code-only integration (one that never produces the JSON report) will
> therefore see every run as `ERROR`. Keep `--output json` so the report markers
> are present.

## CLI

```bash
# bare name defaults to npm; prefixes: npm: pypi: local:
python -m ci.gate npm:left-pad local:./servers/my-mcp
python -m ci.gate --list-file deps.txt --strict --sarif out.sarif
python -m ci.gate --manifest package.json --sarif tracetree.sarif --json result.json
```

`pypi:` targets are parsed but not yet wired to the `twig mcp` detonation path
(which detonates npm packages and local MCP server directories); they surface as
`ERROR`.

## Environment contract

The engine runs packages inside Docker. The gate honors:

- `DOCKER_HOST` — defaults to `unix:///var/run/docker.sock`.
- `TRACETREE_TWIG` — how to invoke the engine (default: the `twig`
  console-script; e.g. `./venv/bin/python3.14 cli.py` in a dev checkout).
- `NPM_CONFIG_REGISTRY` — npm registry (set via the Action's `registry` input).
  **Caveat:** the engine's fetch runs `npm install` inside a Docker container
  that does not currently forward this env, so a custom registry only takes
  effect once the engine (`mcp/sandbox.py` `_npm_prefetch`) passes it into the
  container. Host-level tooling honors it today; the in-container fetch does not.

## GitHub Action

`.github/actions/tracetree-gate/action.yml` (composite) wraps the gate.

**Requires Docker on the runner.** `ubuntu-latest` has it; self-hosted runners
must provide it.

| Input              | Default               | Meaning                                   |
| ------------------ | --------------------- | ----------------------------------------- |
| `targets`          | `""`                  | space/newline-separated specs             |
| `list-file`        | `""`                  | file of specs                             |
| `manifest`         | `""`                  | package.json / lock / requirements.txt    |
| `strict`           | `false`               | fail on NEEDS_REVIEW too                  |
| `allow-network`    | `false`               | **no effect** — detonation is always `--network none`; kept for compatibility |
| `timeout`          | `120`                 | per-target analysis timeout (s)           |
| `registry`         | `""`                  | npm registry URL                          |
| `sarif-path`       | `tracetree-gate.sarif`| SARIF output path                         |
| `fail-on-error`    | `true`                | fail the gate on engine error             |
| `python` / `twig`  | `python3` / `twig`    | interpreter / engine invocation           |

| Output         | Meaning                        |
| -------------- | ------------------------------ |
| `verdict`      | `pass` or `fail`               |
| `passed`       | `true` / `false`               |
| `sarif`        | path to aggregated SARIF       |
| `malicious`    | count of MALICIOUS targets     |
| `needs-review` | count of NEEDS_REVIEW targets  |

See `.github/workflows/example-dependency-gate.yml` for a PR workflow that
detects changed deps, runs the gate, and uploads SARIF via
`github/codeql-action/upload-sarif`.

## Tests

```bash
python -m pytest tests/unit/test_ci_gate.py -q
```

The engine is mocked (a fake runner returns canned exit codes + JSON), so the
decision logic and SARIF aggregation are tested without Docker.
