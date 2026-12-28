"""RE-010 issue 3914: node 115 agent-link collection pass 0x3d973d0 matches (631 B, relocation-checked)."""
import hashlib
import json
from pathlib import Path
from shutil import which
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-link-collect"
WINDOW = "node115-i3914-agent-link-collect-3d973d0"


class AgentLinkCollect115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node 115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout.strip().splitlines()
        self.assertEqual(json.loads(out[-1]), [1, 631, 615, 615])

    def test_records(self):
        records = json.loads((PACKET / "records.json").read_text())
        f = records["functions"]["links"]
        self.assertEqual((f["fde"]["start"], f["fde"]["end"]), (0x3d973d0, 0x3d97647))
        self.assertTrue(f["comparison"]["relocation_qualified"])
        self.assertEqual([r["destination"] for r in f["relocations"]], ["opaque", "import", "import", "opaque"])
        self.assertEqual(hashlib.sha256((PACKET / "body.bin").read_bytes()).hexdigest(), f["source_body_sha256"])

    def test_exact_linked_layouts_and_rejections(self):
        replay = runpy.run_path(str(PACKET / "verify.py"))["check_replay"]
        report = json.loads((PACKET / "records.json").read_bytes())
        row = report["functions"]["links"]
        original = (PACKET / "body.bin").read_bytes()
        replay(report, original)
        for fields in ((0x2d38, 0x48291, 0x481e1, 0x52ae), (0x2ea8, 0x48411, 0x48361, 0x51fe)):
            body = bytearray(original)
            for off, value in zip((116, 211, 387, 590), fields):
                body[off:off + 4] = value.to_bytes(4, "little")
            row["source_body_sha256"] = hashlib.sha256(body).hexdigest()
            replay(report, bytes(body))
            for i in range(len(body)):
                body[i] ^= 1
                with self.assertRaises(ValueError, msg=str(i)):
                    replay(report, bytes(body))
                body[i] ^= 1
            for field in row["relocations"]:
                saved = field["target_va"]
                field["target_va"] = "0x0"
                with self.assertRaises(ValueError):
                    replay(report, bytes(body))
                field["target_va"] = saved
            row["source_body_sha256"] = hashlib.sha256(original).hexdigest()
            with self.assertRaises(ValueError):
                replay(report, bytes(body))

    def test_registered_once(self):
        hits = []
        for shard in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(shard.read_text())["windows"]:
                if w.get("target") == "node115" and w["start"] < 0x3d97647 and w["end"] > 0x3d973d0:
                    hits.append((shard.name, w["id"], w["start"], w["end"]))
        self.assertEqual(hits, [("fp-l1-shared.json", WINDOW, 0x3d973d0, 0x3d97647)])

    def test_manifest_binds_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agent-link-collect/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/found/Cargo.toml', 'probe/found/src/lib.rs', 'probe/src/main.rs', 'records.json', 'relocation-replay/README.md', 'relocation-replay/alternate.log', 'relocation-replay/fresh.log', 'relocation-replay/fresh.py', 'relocation-replay/offline.log', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
