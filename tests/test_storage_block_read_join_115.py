"""RE-009 #3912: JoinHandle polls 0x2e4b3d0 and 0x2e4b110 (packet RE-009-i3912-block-read-join-poll)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-009-i3912-block-read-join-poll"
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
WINDOWS = {0x2e4b3d0: (0x2e4b532, "node115-i3912-block-read-join-2e4b3d0", "storage"),
           0x2e4b110: (0x2e4b27c, "node115-i3912-evm-kvs-join-2e4b110", "node-runtime")}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target_body(start, size):
    from elftools.elf.elffile import ELFFile
    with TARGET.open("rb") as f:
        for s in ELFFile(f).iter_sections():
            if s["sh_flags"] & 4 and s["sh_addr"] <= start < s["sh_addr"] + s["sh_size"]:
                o = start - s["sh_addr"]
                return s.data()[o:o + size]
    raise AssertionError("no text section")


def place(start, code, fields):
    out = bytearray(code)
    for f in fields:
        i = f["offset"]
        value = f["reference"] + f["addend"] - start - i
        if f["kind"] == 22:
            rex, _, modrm = code[i - 3:i]
            out[i - 3:i] = bytes([72 + (rex == 76), 199, 192 | ((modrm >> 3) & 7)])
            value = f["reference"]
        out[i:i + 4] = value.to_bytes(4, "little", signed=True)
    return bytes(out)


class BlockReadJoinPoll(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text())
        self.body = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3912-block-read-join-poll/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'probe.rs', 'rebuild.py', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)

    def test_record_and_registry(self):
        rows = self.doc["records"]
        self.assertEqual([r["start"] for r in rows], list(WINDOWS))
        shard = json.loads((ROOT / "research" / "byte-windows" / "dep-vendored-crates-06.json").read_text())
        windows = shard if isinstance(shard, list) else shard["windows"]
        for row in rows:
            end, key, component = WINDOWS[row["start"]]
            body = self.body[row["source_offset"]:row["source_offset"] + row["bytes"]]
            self.assertEqual((row["end"], row["bytes"]), (end, end - row["start"]))
            self.assertEqual(sha(body), row["source_body_sha256"])
            self.assertTrue(row["relocation_qualified"])
            self.assertEqual(len(row["relocations"]), 13)
            self.assertEqual(row["masked_matches"], [row["start"]])
            (w,) = [w for w in windows if w["id"] == key]
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (row["start"], end, component, "vendored-crates"))
            if row["start"] == 0x2e4b3d0:
                # The point poll now has a fully placed compiler body. Check both
                # that body and the retained unlinked input to the original poll.
                source = w["source"]
                self.assertFalse(w.get("relocations"))
                self.assertEqual((source["encoding"], source["length"]), ("binary", row["bytes"]))
                self.assertEqual(source["body_sha256"], row["target_body_sha256"])
                start = source["offset"]
                placed = (ROOT / source["path"]).read_bytes()[start:start + row["bytes"]]
                self.assertEqual(sha(placed), source["body_sha256"])
                self.assertEqual(placed, place(row["start"], body, row["relocations"]))
                prior = w["prior_candidate"]
                for field in ("id", "start", "end", "target", "component", "dependency", "target_body_sha256"):
                    self.assertEqual(prior[field], w[field], field)
                w = prior
            self.assertEqual(w["source"]["body_sha256"], row["source_body_sha256"])
            self.assertEqual(w["source"]["offset"], row["source_offset"])
            self.assertEqual(w["target_body_sha256"], row["target_body_sha256"])

    @unittest.skipUnless(TARGET.exists(), "node 115 artifact not present")
    def test_placement_reproduces_target(self):
        for row in self.doc["records"]:
            start = row["start"]
            body = self.body[row["source_offset"]:row["source_offset"] + row["bytes"]]
            code = target_body(start, row["bytes"])
            self.assertEqual(sha(code), row["target_body_sha256"])
            self.assertEqual(place(start, body, row["relocations"]), code)
            bad = bytearray(body)
            bad[1] ^= 1
            self.assertNotEqual(place(start, bytes(bad), row["relocations"]), code)


if __name__ == "__main__":
    unittest.main()
