"""RE-001 3906: node 115 named-launch wrapper for the consensus out_recver task (0x5a7b160)."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-spawn-wrapper-w2"
NODE = ROOT / "artifacts/node/115/hl-node"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class SpawnWrapperW2(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-spawn-wrapper-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/src/main.rs', 'offline.log', 'replay.py', 'windows.json'])
        rows = [l.split() for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertEqual(len(rows), 8)
        for digest, rel in rows:
            self.assertEqual(sha((PACKET / rel).read_bytes()), digest, rel)

    def test_body_matches_target_outside_relocations(self):
        doc = json.loads((PACKET / "windows.json").read_text())
        body = (PACKET / "bodies.bin").read_bytes()
        image = NODE.read_bytes()
        self.assertEqual(sha(image), doc["target_sha256"])
        r, = doc["records"]
        self.assertEqual((r["start"], r["end"], r["source_offset"]), (0x5A7B160, 0x5A7B2B2, 0))
        tgt = image[r["start"] - 0x1000:r["end"] - 0x1000]
        self.assertEqual(sha(body), r["source_body_sha256"])
        self.assertEqual(sha(tgt), r["target_body_sha256"])
        self.assertEqual(len(body), 338)
        mask = set(x["offset"] + i for x in r["relocations"] for i in range(x["width"]))
        self.assertEqual(len(r["relocations"]), 18)
        for i in range(len(body)):
            if i not in mask:
                self.assertEqual(body[i], tgt[i], hex(r["start"] + i))
        dests = [r["start"] + x["offset"] - x["addend"] + int.from_bytes(tgt[x["offset"]:x["offset"] + 4], "little", signed=True)
                 for x in r["relocations"]]
        self.assertEqual([hex(d) for d in dests], [f["target"] for f in r["fields"]])
        self.assertIn(0x15D6730, dests)

    def test_registered_once(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())
        ids = [w["id"] for w in shard["windows"] if w["start"] < 0x5A7B2B2 and w["end"] > 0x5A7B160]
        self.assertEqual(ids, ["node115-foundation-spawn-wrapper-5a7b160"])
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for f in ("bodies.bin", "windows.json"):
            rel = "research/work-items/RE-001-node115-foundation-spawn-wrapper-w2/" + f
            self.assertEqual(pins[rel], sha((ROOT / rel).read_bytes()))


if __name__ == "__main__":
    unittest.main()
