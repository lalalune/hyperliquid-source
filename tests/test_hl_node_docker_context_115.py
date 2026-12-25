"""The documented Docker build snippet must produce a context that
contains every file src/hl-node/Dockerfile COPYs from the context,
and must work in a fresh clone (work/ is gitignored, so absent)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DockerContextSnippetTest(unittest.TestCase):
    def test_snippet_covers_dockerfile_copy_sources(self):
        readme = (ROOT / "src/hl-node/README.md").read_text()
        dockerfile = (ROOT / "src/hl-node/Dockerfile").read_text()
        copy_sources = [
            line.split()[1]
            for line in dockerfile.splitlines()
            if line.startswith("COPY ") and "--from=" not in line
        ]
        self.assertTrue(copy_sources)
        match = re.search(r"git ls-files -z -- ([^|]+) \| tar -cf work/context\.tar", readme)
        self.assertIsNotNone(match, "docker context snippet not found")
        pathspecs = match.group(1).split()
        for source in copy_sources:
            self.assertTrue(
                any(source == spec or source.startswith(spec.rstrip("/") + "/")
                    for spec in pathspecs),
                f"Dockerfile COPY {source} not in snippet pathspecs {pathspecs}",
            )

    def test_snippet_creates_work_dir_before_tar(self):
        readme = (ROOT / "src/hl-node/README.md").read_text()
        self.assertIn("work/", (ROOT / ".gitignore").read_text())
        self.assertLess(readme.index("mkdir -p work"),
                        readme.index("tar -cf work/context.tar"))


if __name__ == "__main__":
    unittest.main()
