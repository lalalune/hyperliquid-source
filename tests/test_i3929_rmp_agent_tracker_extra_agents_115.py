"""Replay of RE-002-i3929-rmp-agent-tracker-extra-agents (node 115, issue 3929)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-rmp-agent-tracker-extra-agents"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

CALLER_COMPONENT = {0x415c1d0: "abci", 0x22304b0: "exchange"}


class RmpAgentTrackerExtraAgents(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rmp-agent-tracker-extra-agents/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/main.rs', 'harness/util/Cargo.toml', 'harness/util/src/lib.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_and_controls(self):
        out = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True, check=True).stdout
        self.assertIn(out.strip(), (PACKET / "offline.log").read_text())

    def test_windows(self):
        """A replaced automatic copy entry keeps its component; new windows take the component of their caller."""
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text())["records"]}
        prefix = PACKET.relative_to(ROOT).as_posix() + "/"
        mine = []
        for w in load_registry(ROOT)["windows"]:
            cur = w
            while cur:
                if cur.get("source", {}).get("path", "").startswith(prefix):
                    mine.append(cur)
                    break
                cur = cur.get("prior_candidate")
        self.assertTrue(mine)
        for w in mine:
            self.assertEqual(w["end"], records[w["start"]]["end"])
            self.assertEqual(w["dependency"], "vendored-crates")
            expected = w["prior_candidate"]["component"] if "prior_candidate" in w else CALLER_COMPONENT.get(w["start"])
            self.assertEqual(w["component"], expected)

    def test_one_dependency_hint(self):
        """The build changes rmp-serde only by the inline hint on UnknownLengthCompound::from."""
        text = (PACKET / "verify.py").read_text()
        self.assertIn('HINT = "    fn from(se: &Serializer<W, C>) -> Self {"', text)
        self.assertEqual(text.count("enc.write_text("), 1)


if __name__ == "__main__":
    unittest.main()
