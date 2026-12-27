"""RE-001 #3914. Replay same-time deposit quotes against the pinned node."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-i3914-bole-quote-115"


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class BoleQuote(unittest.TestCase):
    def test_deposit_vectors_and_corruptions(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/verify.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_paired_deposit_paths(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/paired.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_settlement_amount_and_bound(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/settlement.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_single_token_outflows(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/outflow.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_in_place_outflows(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/inline.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_outflow_sequence(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/sequence.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_manifest(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
