"""Three versions drifted apart in 0.2.13 (README 0.2.12, plugin.json 0.2.11, pyproject 0.2.15)."""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def version() -> str:
    for line in (ROOT / "pyproject.toml").read_text(encoding="utf-8").splitlines():
        if line.startswith("version = "):
            return line.split('"')[1]
    raise AssertionError("no version")


class Versions(unittest.TestCase):
    def test_every_plugin_manifest_matches_pyproject(self):
        for path in sorted((ROOT / "gamai_plugins" / "plugins").glob("*/plugin.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(doc["version"], version(), path)

    def test_the_module_version_matches_pyproject(self):
        from gamai_plugins import __version__
        self.assertEqual(__version__, version())

    def test_the_readme_status_line_matches_pyproject(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        found = re.search(r"> Status: `([0-9.]+)`", readme)
        self.assertIsNotNone(found)
        self.assertEqual(found.group(1), version())

    def test_the_readme_tool_list_matches_the_server(self):
        # the smoke test in scripts/smoke_mcp.py already asserts the shape; here the names must appear
        done = subprocess.run([sys.executable, "-m", "gamai_plugins.mcp", "--selftest"],
                              cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        names = json.loads(done.stdout)["names"]
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for name in names:
            self.assertIn(name, readme, name)
