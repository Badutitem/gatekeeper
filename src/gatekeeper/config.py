"""Gatekeeper configuration: ``.agentware.toml`` + ``.env``, stdlib only.

Rules (BUILD-SPEC, config.py):
- ``.agentware.toml`` parsed with ``tomllib``; any missing key falls
  back to the defaults in this file.
- ``.env`` parsed by hand (``KEY=VALUE`` lines, comments ignored,
  no quote magic). ``GATEKEEPER_MODE`` defaults to ``mock``.
  ``live`` is refused at load: no live planner exists in this build.
- Real environment variables win over ``.env`` file values.
- Never log or print any ``*_KEY`` / ``*_TOKEN`` / ``*_SECRET`` /
  ``*_PASSWORD`` value — use :func:`safe_env` / :func:`describe`.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field

SECRET_SUFFIXES = ("_KEY", "_TOKEN", "_SECRET", "_PASSWORD")

DEFAULT_TRACK = "inbox-calendar"


@dataclass(frozen=True)
class Budgets:
    """Hard caps, enforced by the policy engine (G4)."""

    max_steps: int = 200
    max_wall_seconds: int = 900
    max_llm_calls: int = 40
    max_items: int = 50


@dataclass(frozen=True)
class Paths:
    corpus: str = "data/corpus.json"
    out_dir: str = "out"
    audit_file: str = "audit.jsonl"


@dataclass(frozen=True)
class Config:
    mode: str = "mock"
    track: str = DEFAULT_TRACK
    budgets: Budgets = field(default_factory=Budgets)
    paths: Paths = field(default_factory=Paths)
    llm_provider: str = ""
    llm_model: str = ""
    llm_api_key: str = ""


def is_secret_key(name: str) -> bool:
    """True for key names whose values must never be logged."""
    return name.upper().endswith(SECRET_SUFFIXES)


def redact_value(name: str, value: str) -> str:
    """Mask a secret value; pass other values through unchanged."""
    if value and is_secret_key(name):
        return "***"
    return value


def safe_env(env: dict) -> dict:
    """A copy of *env* with every secret value masked (safe to log)."""
    return {k: redact_value(k, v) for k, v in env.items()}


def load_env_file(path) -> dict:
    """Parse a ``.env`` file by hand. Missing file -> empty dict.

    Lines: ``KEY=VALUE``; blank lines and ``#`` comments ignored;
    no quote handling — values are taken literally after stripping
    surrounding whitespace.
    """
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        values[key] = value.strip()
    return values


def load_toml_file(path) -> dict:
    """Parse a TOML file. Missing file -> empty dict.

    Raises ValueError on malformed TOML (a config error, never
    silently ignored).
    """
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError:
        return {}
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"malformed TOML in {path}: {exc}") from exc


def _positive_int(value, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"budget {name} must be a positive integer, got {value!r}")
    return value


def load_config(root: str = ".", env: dict | None = None) -> Config:
    """Load the effective config for a run rooted at *root*.

    Precedence: real environment > ``.env`` file > ``.agentware.toml``
    > built-in defaults. ``env`` defaults to ``os.environ``; pass an
    explicit mapping in tests to avoid leaking the ambient env.
    """
    environ = os.environ if env is None else env
    toml = load_toml_file(os.path.join(root, ".agentware.toml"))
    file_env = load_env_file(os.path.join(root, ".env"))
    # Real env wins over the .env file.
    effective = {**file_env, **dict(environ)}

    mode = effective.get("GATEKEEPER_MODE", "mock").strip().lower()
    if mode == "live":
        raise ValueError(
            "GATEKEEPER_MODE='live' is not supported: no live planner "
            "exists in this build; use 'mock'")
    if mode != "mock":
        raise ValueError(f"GATEKEEPER_MODE must be 'mock', got {mode!r}")

    toml_budgets = toml.get("budgets", {}) or {}
    if not isinstance(toml_budgets, dict):
        raise ValueError("[budgets] in .agentware.toml must be a table")
    budgets = Budgets(
        max_steps=_positive_int(
            toml_budgets.get("max_steps", Budgets.max_steps), "max_steps"
        ),
        max_wall_seconds=_positive_int(
            toml_budgets.get("max_wall_seconds", Budgets.max_wall_seconds),
            "max_wall_seconds",
        ),
        max_llm_calls=_positive_int(
            toml_budgets.get("max_llm_calls", Budgets.max_llm_calls),
            "max_llm_calls",
        ),
        max_items=_positive_int(
            toml_budgets.get("max_items", Budgets.max_items), "max_items"
        ),
    )

    toml_paths = toml.get("paths", {}) or {}
    if not isinstance(toml_paths, dict):
        raise ValueError("[paths] in .agentware.toml must be a table")
    paths = Paths(
        corpus=str(toml_paths.get("corpus", Paths.corpus)),
        out_dir=str(
            effective.get("GATEKEEPER_OUT_DIR", toml_paths.get("out_dir", Paths.out_dir))
        ),
        audit_file=str(toml_paths.get("audit_file", Paths.audit_file)),
    )

    agentware = toml.get("agentware", {}) or {}
    track = str(agentware.get("track", DEFAULT_TRACK))

    return Config(
        mode=mode,
        track=track,
        budgets=budgets,
        paths=paths,
        llm_provider=effective.get("LLM_PROVIDER", "").strip(),
        llm_model=effective.get("LLM_MODEL", "").strip(),
        llm_api_key=effective.get("LLM_API_KEY", ""),
    )


def describe(config: Config) -> str:
    """One-line, log-safe summary of a config (secrets masked)."""
    key_state = "set" if config.llm_api_key else "unset"
    return (
        f"Gatekeeper mode={config.mode} track={config.track} "
        f"budgets=steps:{config.budgets.max_steps} "
        f"wall:{config.budgets.max_wall_seconds}s "
        f"llm:{config.budgets.max_llm_calls} items:{config.budgets.max_items} "
        f"out_dir={config.paths.out_dir} "
        f"llm={config.llm_provider or '-'}/{config.llm_model or '-'} "
        f"api_key={key_state}"
    )
