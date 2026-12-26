"""The devcontainer build context must not be the whole repository.

devcontainer.json set build.context to ".." (the repository root,
relative to .devcontainer/) although the Dockerfile copies nothing
from the context. Every build therefore tarred and transferred the
entire checkout -- .git, LFS artifacts, .venv, node_modules -- and an
unreadable or oversized file anywhere in the tree could fail a build
that never reads it. There is no .dockerignore to trim it.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DevcontainerBuildContextTests(unittest.TestCase):
    def test_context_is_the_devcontainer_directory(self):
        config = json.loads(
            (ROOT / ".devcontainer/devcontainer.json").read_text())
        dockerfile = (ROOT / ".devcontainer/Dockerfile").read_text()
        # Nothing is copied from the context, so it need not (and must
        # not) span the repository.
        self.assertIsNone(re.search(r"^(COPY|ADD) ", dockerfile, re.M))
        self.assertEqual(config["build"]["dockerfile"], "Dockerfile")
        self.assertEqual(config["build"]["context"], ".")


if __name__ == "__main__":
    unittest.main()
