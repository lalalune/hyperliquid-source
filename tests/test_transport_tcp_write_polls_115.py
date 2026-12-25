"""Offline replay of the node #115 TCP write poll packet (RE-012-node115-tcp-write-polls)."""
import gzip
import hashlib
import importlib.util
import json
import re
import struct
import unittest
from pathlib import Path

from tests.replaced_rows import ReplacedRows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-tcp-write-polls"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {"write-body": "node115-fp-chunk-write-5ab5be0", "write-timed": "node115-fp-greeting-write-2b7a290"}


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def relax(code, field):
    prefix, op, modrm = code[field - 3:field]
    if op != 0x8B or prefix not in (0x48, 0x4C) or modrm & 0xC7 != 0x05:
        raise ValueError("not a GOTTPOFF load")
    return bytes([0x49 if prefix == 0x4C else 0x48, 0xC7, 0xC0 | (modrm >> 3) & 7])


def place(start, rebuilt, fields):
    body = bytearray(rebuilt)
    for f in fields:
        at = f["offset"]
        if body[at:at + 4] != bytes(4):
            raise ValueError("relocation field is not empty")
        if f["kind"] == "gottpoff":
            body[at - 3:at] = relax(body, at)
            value = int(f["target"].split()[1])
        else:
            value = int(f["target"], 16) - (start + at) + f["addend"]
        struct.pack_into("<i", body, at, value)
    return bytes(body)


class TcpWritePolls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())
        cls.results = json.loads((PACKET / "results.json").read_text())

    def load(self, key):
        rec = self.records["functions"][key]
        rebuilt = bytes.fromhex((PACKET / f"{key}.rebuilt.hex").read_text())
        placed = bytes.fromhex((PACKET / f"{key}.placed.hex").read_text())
        return rec, rebuilt, placed

    def test_recorded_fields_turn_the_object_into_the_target_body(self):
        self.assertEqual(self.records["target"], SHA)
        for key in WINDOWS:
            rec, rebuilt, placed = self.load(key)
            self.assertEqual(len(rebuilt), rec["size"])
            self.assertEqual(sha(rebuilt), rec["rebuilt_sha256"])
            body = place(int(rec["start"], 16), rebuilt, rec["fields"])
            self.assertEqual(body, placed)
            self.assertEqual(sha(body), rec["target_body_sha256"])
            self.assertEqual(sha(body), rec["placed_sha256"])
            masked = {f["offset"] + i for f in rec["fields"] for i in range(4)}
            masked |= {f["offset"] - i for f in rec["fields"] if f["kind"] == "gottpoff" for i in (1, 2, 3)}
            self.assertEqual(self.results["functions"][key]["raw_equal"],
                             sum(a == b for a, b in zip(rebuilt, body)))
            self.assertTrue(all(rebuilt[i] == body[i] for i in range(len(body)) if i not in masked))

    def test_bindings_are_one_to_one(self):
        for key in WINDOWS:
            rec, _, _ = self.load(key)
            pairs = {((f["kind"] == "gotpcrel"), f["symbol"], f["target"]) for f in rec["fields"]}
            symbols = {(g, s) for g, s, _ in pairs}
            targets = {(g, t) for g, _, t in pairs}
            self.assertEqual(len(pairs), len(symbols))
            self.assertEqual(len(pairs), len(targets))
            self.assertEqual(len(symbols), self.results["functions"][key]["referents"])

    def test_corrupted_records_are_rejected(self):
        rec, rebuilt, placed = self.load("write-timed")
        for index in (0, len(rec["fields"]) // 2, len(rec["fields"]) - 1):
            fields = [dict(f) for f in rec["fields"]]
            f = fields[index]
            if f["kind"] == "gottpoff":
                f["target"] = "tpoff %d" % (int(f["target"].split()[1]) + 8)
            else:
                f["target"] = hex(int(f["target"], 16) + 1)
            self.assertNotEqual(place(int(rec["start"], 16), rebuilt, fields), placed)
        tls = [f for f in rec["fields"] if f["kind"] == "gottpoff"]
        self.assertEqual(len(tls), self.results["functions"]["write-timed"]["relaxed_tls"])
        damaged = bytearray(rebuilt)
        damaged[tls[0]["offset"] - 2] = 0x8D
        with self.assertRaises(ValueError):
            place(int(rec["start"], 16), bytes(damaged), rec["fields"])
        with self.assertRaises(ValueError):
            place(int(rec["start"], 16), placed, rec["fields"])

    def test_registry_uses_the_placed_bodies_once(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-transport.json").read_text())
        rows = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_text()))
        for key, wid in WINDOWS.items():
            rec, _, placed = self.load(key)
            start = int(rec["start"], 16)
            found = [w for w in shard["windows"] if w["start"] < start + rec["size"] and w["end"] > start]
            self.assertEqual([w["id"] for w in found], [wid])
            # A later packet may replace the row; the replaced row stays as prior_candidate.
            path = f"research/work-items/RE-012-node115-tcp-write-polls/{key}.placed.hex"
            w = rows.pinned(found[0], lambda row: row["source"]["path"] == path)
            self.assertEqual((w["start"], w["end"]), (start, start + rec["size"]))
            self.assertEqual(w["source"]["path"], path)
            self.assertEqual(w["source"]["body_sha256"], sha(placed))
            self.assertEqual(w["target_body_sha256"], sha(placed))
            self.assertNotIn("comparison_mode", w)
            self.assertEqual(w["prior_candidate"]["comparison_mode"], "extent-mismatch")

    @unittest.skipUnless(NODE.exists(), "node #115 binary required")
    def test_placed_bodies_are_the_node_bytes(self):
        data = NODE.read_bytes()
        self.assertEqual(sha(data), SHA)
        shoff, = struct.unpack_from("<Q", data, 0x28)
        entsize, count, strndx = struct.unpack_from("<HHH", data, 0x3A)
        sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]
        names = sections[strndx][4]
        text, = [s for s in sections if data[names + s[0]:data.index(b"\0", names + s[0])] == b".text"]
        for key in WINDOWS:
            rec, _, placed = self.load(key)
            off = text[4] + int(rec["start"], 16) - text[3]
            self.assertEqual(data[off:off + rec["size"]], placed)


def cgusim():
    spec = importlib.util.spec_from_file_location("cgusim", PACKET / "cgusim.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CodegenUnitSimulation(unittest.TestCase):
    """cgusim.py's merge rule replayed offline on the recorded rustc 1.95 partitions."""
    FIXTURES = ("body-2", "timed-4", "recon-4-company", "recon-5-vecpad")

    @classmethod
    def setUpClass(cls):
        blobs = {n: (PACKET / "cgusim" / (n + ".json.gz")).read_bytes() for n in cls.FIXTURES}
        if any(b.startswith(b"version https://git-lfs") for b in blobs.values()):
            raise unittest.SkipTest("cgusim fixtures are Git LFS pointers; run git lfs pull")
        cls.sim = cgusim()
        cls.runs = {n: json.loads(gzip.decompress(b)) for n, b in blobs.items()}

    def predict(self, run, size=None):
        initial = {k: set(v) for k, v in run["initial"].items()}
        return self.sim.simulate(initial, size or run["size"], run["units"])

    def test_sizes_match_rustc_and_partitions_match_exactly(self):
        for name, run in self.runs.items():
            totals = [0] * len(run["rustc_initial"])
            for item, units in run["initial"].items():
                for u in units:
                    totals[u] += run["size"][item]
            self.assertEqual(totals, run["rustc_initial"], name)
            pred, units = self.predict(run)
            self.assertEqual([t for _, t, _ in units], run["rustc_final"], name)
            self.assertEqual({k: sorted(v) for k, v in pred.items()}, run["real"], name)

    def test_size_errors_change_the_partition(self):
        body = self.runs["body-2"]
        size = dict(body["size"])
        # The Copy-only SpecExtend impl (11) applied to the non-Copy company types (5).
        for item in size:
            if "SpecExtend<&company::Z<" in item:
                size[item] = 11
        pred, _ = self.predict(body, size)
        self.assertNotEqual({k: sorted(v) for k, v in pred.items()}, body["real"])
        recon = self.runs["recon-5-vecpad"]
        size = dict(recon["size"])
        solved = [m for m in recon["missing"] if "DedupSortedIter" in m or "btree::node::Handle" in m]
        self.assertEqual(sorted(size[m] for m in solved), [2, 3])
        for item in solved:
            size[item] = 4  # the shape guess before solving from rustc's unit totals
        pred, _ = self.predict(recon, size)
        self.assertNotEqual({k: sorted(v) for k, v in pred.items()}, recon["real"])

    def test_vecpad_moves_only_drain_producer_drop(self):
        def unit(run, pattern):
            item, = [k for k in run["real"] if re.search(pattern, k)]
            return run["real"][item]
        drop = r"^fn <rayon::vec::DrainProducer<'_, u64> as std::ops::Drop>::drop$"
        job = r"StackJob::<rayon_core::latch::SpinLatch.*LinkedList.*run_inline"
        lists = r"^fn <std::collections::LinkedList<std::vec::Vec<\(u64, px::Mark\)>> as std::ops::Drop>::drop$"
        four, five = self.runs["recon-4-company"], self.runs["recon-5-vecpad"]
        self.assertEqual(unit(four, drop), unit(four, job))
        self.assertNotEqual(unit(five, drop), unit(five, job))
        for run in (four, five):
            self.assertNotEqual(unit(run, lists), unit(run, job))
        log = (PACKET / "cleanup-tail/probe.log").read_text()
        rows = {m.group(1): m.group(2) for m in re.finditer(r"^(cgu\S+): \S+ (size .*)$", log, re.M)}
        self.assertEqual(rows["cgu5-company"], rows["cgu5-vecpad"])
        self.assertIn("size 1618/1618", rows["cgu4-company"])
        self.assertIn("size 1586/1618", rows["cgu5-vecpad"])


if __name__ == "__main__":
    unittest.main()
