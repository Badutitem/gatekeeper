"""Tests for config.py: toml/.env parsing, fallbacks, secret safety."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.config import (  # noqa: E402
    Config,
    describe,
    is_secret_key,
    load_config,
    load_env_file,
    load_toml_file,
    redact_value,
    safe_env,
)


class TestSecretHandling(unittest.TestCase):
    def test_is_secret_key(self):
        for name in ("LLM_API_KEY", "api_key", "AUTH_TOKEN", "DB_SECRET",
                     "MY_PASSWORD"):
            self.assertTrue(is_secret_key(name), name)
        for name in ("MODE", "TITLE", "PROVIDER", "KEYRING"):
            self.assertFalse(is_secret_key(name), name)

    def test_redact_value_masks_only_secrets(self):
        self.assertEqual(redact_value("LLM_API_KEY", "sk-abc"), "***")
        self.assertEqual(redact_value("MODE", "mock"), "mock")
        self.assertEqual(redact_value("LLM_API_KEY", ""), "")

    def test_safe_env_masks_secrets(self):
        masked = safe_env({"LLM_API_KEY": "sk-abc", "MODE": "mock"})
        self.assertEqual(masked["LLM_API_KEY"], "***")
        self.assertEqual(masked["MODE"], "mock")

    def test_describe_never_leaks_key(self):
        cfg = Config(mode="live", llm_provider="x", llm_model="y",
                     llm_api_key="sk-very-secret")
        self.assertNotIn("sk-very-secret", describe(cfg))
        self.assertIn("api_key=set", describe(cfg))


class TestEnvParsing(unittest.TestCase):
    def test_parse_basic(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env",
                                       delete=False) as fh:
            fh.write("# comment\n\nGATEKEEPER_MODE=live\n")
            fh.write("LLM_MODEL=gpt-x\nEMPTY=\nBADLINE\n")
            path = fh.name
        try:
            values = load_env_file(path)
        finally:
            os.unlink(path)
        self.assertEqual(values["GATEKEEPER_MODE"], "live")
        self.assertEqual(values["LLM_MODEL"], "gpt-x")
        self.assertEqual(values["EMPTY"], "")
        self.assertNotIn("BADLINE", values)

    def test_missing_env_file_is_empty(self):
        self.assertEqual(load_env_file("/nonexistent/.env"), {})


class TestTomlParsing(unittest.TestCase):
    def test_missing_toml_is_empty(self):
        self.assertEqual(load_toml_file("/nonexistent/x.toml"), {})

    def test_malformed_toml_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".toml",
                                       delete=False) as fh:
            fh.write("[budgets\nmax_steps = 1\n")
            path = fh.name
        try:
            with self.assertRaises(ValueError):
                load_toml_file(path)
        finally:
            os.unlink(path)


class TestLoadConfig(unittest.TestCase):
    def _write_root(self, tmp, toml="", env=""):
        if toml:
            with open(os.path.join(tmp, ".agentware.toml"), "w") as fh:
                fh.write(toml)
        if env:
            with open(os.path.join(tmp, ".env"), "w") as fh:
                fh.write(env)

    def test_defaults_with_no_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(tmp, env={})
        self.assertEqual(cfg.mode, "mock")
        self.assertEqual(cfg.budgets.max_steps, 200)
        self.assertEqual(cfg.budgets.max_wall_seconds, 900)
        self.assertEqual(cfg.budgets.max_llm_calls, 40)
        self.assertEqual(cfg.budgets.max_items, 50)
        self.assertEqual(cfg.paths.corpus, "data/corpus.json")
        self.assertEqual(cfg.paths.out_dir, "out")
        self.assertEqual(cfg.llm_api_key, "")

    def test_partial_toml_falls_back_per_key(self):
        toml = '[budgets]\nmax_steps = 5\n\n[paths]\nout_dir = "runs"\n'
        with tempfile.TemporaryDirectory() as tmp:
            self._write_root(tmp, toml=toml)
            cfg = load_config(tmp, env={})
        self.assertEqual(cfg.budgets.max_steps, 5)
        self.assertEqual(cfg.budgets.max_wall_seconds, 900)  # default kept
        self.assertEqual(cfg.paths.out_dir, "runs")
        self.assertEqual(cfg.paths.corpus, "data/corpus.json")

    def test_env_file_sets_mode_and_llm(self):
        # Live was refused at config load (Phase 1): the .env file may
        # still carry provider/key fields, but the mode must be mock.
        env = "GATEKEEPER_MODE=mock\nLLM_PROVIDER=acme\nLLM_API_KEY=sk-x\n"
        with tempfile.TemporaryDirectory() as tmp:
            self._write_root(tmp, env=env)
            cfg = load_config(tmp, env={})
        self.assertEqual(cfg.mode, "mock")
        self.assertEqual(cfg.llm_provider, "acme")
        self.assertEqual(cfg.llm_api_key, "sk-x")

    def test_real_env_beats_env_file(self):
        env = "GATEKEEPER_MODE=live\n"
        with tempfile.TemporaryDirectory() as tmp:
            self._write_root(tmp, env=env)
            cfg = load_config(tmp, env={"GATEKEEPER_MODE": "mock"})
        self.assertEqual(cfg.mode, "mock")

    def test_env_out_dir_beats_toml(self):
        toml = '[paths]\nout_dir = "toml-out"\n'
        with tempfile.TemporaryDirectory() as tmp:
            self._write_root(tmp, toml=toml)
            cfg = load_config(tmp, env={"GATEKEEPER_OUT_DIR": "env-out"})
        self.assertEqual(cfg.paths.out_dir, "env-out")

    def test_bad_mode_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_config(tmp, env={"GATEKEEPER_MODE": "turbo"})

    def test_non_positive_budget_raises(self):
        toml = "[budgets]\nmax_steps = 0\n"
        with tempfile.TemporaryDirectory() as tmp:
            self._write_root(tmp, toml=toml)
            with self.assertRaises(ValueError):
                load_config(tmp, env={})

    def test_non_integer_budget_raises(self):
        toml = '[budgets]\nmax_steps = "many"\n'
        with tempfile.TemporaryDirectory() as tmp:
            self._write_root(tmp, toml=toml)
            with self.assertRaises(ValueError):
                load_config(tmp, env={})


if __name__ == "__main__":
    unittest.main()
