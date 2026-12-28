"""The review build must reject live entry points before touching state."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import live_runner


class ReviewBuild(unittest.TestCase):
    def test_refusal_precedes_setup(self):
        runner = Path(live_runner.__file__).resolve()
        for flag in ("--check", "--initialize", "--execute"):
            with self.subTest(flag=flag), tempfile.TemporaryDirectory() as home:
                result = subprocess.run(
                    [sys.executable, "-B", str(runner), flag], env={"HOME": home},
                    cwd=home, capture_output=True, timeout=15, text=True,
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("stage=deployment", result.stderr)
                self.assertFalse(result.stdout)
                self.assertEqual(list(Path(home).iterdir()), [])

    def test_no_model_credentials(self):
        with patch("live_runner.prepare_advise") as prepare:
            with self.assertRaisesRegex(ValueError, "unconfigured deployment"):
                live_runner.advise("offline")
            prepare.assert_not_called()
