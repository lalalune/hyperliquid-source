"""RE-001 #3914. The direct reserve functions and their quote callers."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-bole-update-115"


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


class BoleUpdate(unittest.TestCase):
    def test_direct_and_composed_updates(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-update-115/replay.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

class PacketManifest(unittest.TestCase):
    def test_packet_manifest(self):
        external = set()
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)


