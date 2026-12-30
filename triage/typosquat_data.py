"""Bundled top-popular package names for the typosquat scorer.

A small, offline top-N list per registry. Kept intentionally compact: the
typosquat signal only needs the *very* popular names (the ones worth
impersonating). This bundles so triage stays deterministic and works offline;
it can be regenerated later from registry rankings, but the detonation engine
-- not this list -- is the source of truth on maliciousness.
"""
from __future__ import annotations

# Top npm packages (download rank, de-scoped). Impersonation targets.
TOP_NPM = [
    "react", "react-dom", "lodash", "axios", "express", "chalk", "commander",
    "debug", "request", "moment", "webpack", "babel-core", "typescript",
    "jquery", "underscore", "bluebird", "async", "colors", "yargs", "glob",
    "minimist", "node-fetch", "uuid", "dotenv", "body-parser", "cors",
    "mongoose", "socket.io", "redux", "vue", "next", "eslint", "prettier",
    "rimraf", "fs-extra", "semver", "cross-env", "nodemon", "ws", "got",
    "cheerio", "ethers", "web3", "bignumber.js", "classnames", "styled-components",
    "left-pad", "is-odd", "ms", "qs",
]

# Top PyPI packages (download rank). Impersonation targets.
TOP_PYPI = [
    "requests", "urllib3", "setuptools", "numpy", "pandas", "boto3", "six",
    "python-dateutil", "certifi", "idna", "charset-normalizer", "pyyaml",
    "click", "flask", "django", "jinja2", "werkzeug", "cryptography", "pillow",
    "scipy", "matplotlib", "pytest", "wheel", "pip", "attrs", "aiohttp",
    "beautifulsoup4", "lxml", "sqlalchemy", "redis", "celery", "fastapi",
    "pydantic", "httpx", "tornado", "scikit-learn", "tensorflow", "torch",
    "openai", "colorama", "rich", "typer", "tqdm", "packaging", "protobuf",
    "google-api-python-client", "awscli", "psutil", "paramiko", "selenium",
]

_TOP = {"npm": TOP_NPM, "pypi": TOP_PYPI}


def top_names(registry: str) -> list[str]:
    """Return the bundled top-N names for a registry (empty if unknown)."""
    return _TOP.get(registry, [])
