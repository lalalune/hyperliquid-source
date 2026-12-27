"""devcontainer.json must stay consistent with the image and setup.

CI never builds the devcontainer, so this file is only checked when a
test reads it: the build must name the Dockerfile beside it, the run
platform must match the Dockerfile's forced platform (the pinned Node
tarball is linux-x64), and postCreateCommand must run the setup script
that exists in the checkout.
"""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DevcontainerConfigTest(unittest.TestCase):
    def test_config_matches_dockerfile_and_setup(self):
        config = json.loads(
            (ROOT / ".devcontainer" / "devcontainer.json").read_text(
                encoding="utf-8"))
        dockerfile = (ROOT / ".devcontainer" / "Dockerfile").read_text(
            encoding="utf-8")

        self.assertEqual(config["build"]["dockerfile"], "Dockerfile")
        match = re.search(r"^FROM --platform=(\S+) ", dockerfile, re.M)
        self.assertIsNotNone(match, "Dockerfile forces no platform")
        self.assertIn("--platform=" + match.group(1), config["runArgs"])
        self.assertEqual(config["postCreateCommand"], "./scripts/setup.sh")
        self.assertTrue((ROOT / "scripts" / "setup.sh").is_file())


if __name__ == "__main__":
    unittest.main()
