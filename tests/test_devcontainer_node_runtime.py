"""The devcontainer must ship the pinned Node runtime REA requires.

package.json engines, .nvmrc and config/rea.json preferred_node all pin
Node 24.22.1, and tools/rea.py refuses to run (``make rea-install``,
``make rea-doctor``, ...) without a supported node plus npm beside it.
The devcontainer image installed neither node nor nvm, so every REA
command failed in a fresh devcontainer even though it is the repo's
Linux amd64 research environment.
"""
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


class DevcontainerNodeRuntimeTest(unittest.TestCase):
    def test_dockerfile_installs_pinned_node_with_npm(self):
        nvmrc = (ROOT / ".nvmrc").read_text(encoding="utf-8").strip()
        config = json.loads(
            (ROOT / "config" / "rea.json").read_text(encoding="utf-8"))
        package = json.loads(
            (ROOT / "package.json").read_text(encoding="utf-8"))
        dockerfile = (ROOT / ".devcontainer" / "Dockerfile").read_text(
            encoding="utf-8")

        self.assertEqual(config["preferred_node"], nvmrc)
        self.assertIn("^" + nvmrc, package["engines"]["node"])

        match = re.search(r"^ARG NODE_VERSION=(\S+)$", dockerfile, re.M)
        self.assertIsNotNone(
            match, "devcontainer Dockerfile installs no pinned Node")
        self.assertEqual(match.group(1), nvmrc)
        # Official linux-x64 tarball (image is forced linux/amd64),
        # checksum-verified, unpacked where rea.py discovers node and
        # the npm shim beside it (/usr/local/bin/node + npm).
        self.assertIn("node-v${NODE_VERSION}-linux-x64.tar.xz", dockerfile)
        self.assertIn("sha256sum -c -", dockerfile)
        self.assertIn("-C /usr/local --strip-components=1", dockerfile)
        self.assertIn("/usr/local/bin/npm", dockerfile)


if __name__ == "__main__":
    unittest.main()
