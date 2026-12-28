"""RE-001 #3914 vote loader and its Rust comparison."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-vote-loader-115"


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if (name.startswith("/") or ".." in name.split("/")) and name not in external:
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class VoteLoader(unittest.TestCase):
    def test_tracker_calls_unwind_and_deduplication(self):
        subprocess.run([sys.executable, "-B", str(PACKET / "check.py")], cwd=ROOT, check=True)

    def test_registered_operands(self):
        checker = ROOT / "research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py"
        result = subprocess.check_output(
            [sys.executable, "-B", str(checker), str(PACKET), "--check"], cwd=ROOT, text=True)
        self.assertEqual(result, (PACKET / "offline.log").read_text().split("\n", 1)[1])


class Evidence(unittest.TestCase):
    def test_manifest(self):
        external = set()
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(sha256((PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
