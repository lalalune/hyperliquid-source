"""Replay and negative controls for RE-004-node115-priv-qty-any-num."""
import hashlib
import importlib.util
import json
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-priv-qty-any-num"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrivQtyAnyNum(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load("census_priv_qty_any_num", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
        cls.mod.HERE = PACKET
        cls.doc = cls.mod.verify()

    def test_totals(self):
        self.assertEqual((self.doc["windows_total"], self.doc["bytes_total"]), (21, 14325))
        sizes = sorted(set(w["end"] - w["start"] for w in self.doc["windows"]))
        self.assertEqual(sizes, [275, 640, 703, 760, 896])

    def test_label_follows_the_error_formatter_callees(self):
        here = os.getcwd()
        os.chdir(ROOT)
        try:
            relabel = load("relabel_priv_qty_any_num", PACKET / "relabel.py")
            labels = relabel.formatter_labels()
            target = self.mod.Target()
            seen = set()
            for w in self.doc["windows"]:
                hits = relabel.formatter_calls(target, w, labels)
                if "Share" in w["symbol"]:
                    self.assertEqual(hits, [])
                    continue
                types = set(labels[d].split(" ")[0] for _, d in hits)
                self.assertEqual(len(types), 1, hex(w["start"]))
                ty = types.pop()
                self.assertIn("::" + ty + " as ", w["symbol"], hex(w["start"]))
                seen.add(ty)
        finally:
            os.chdir(here)
        self.assertEqual(seen, set(["NtlPriv", "BigNtlPriv", "SzPriv", "WeiPriv", "NtliPriv", "SziPriv", "PxPriv"]))

    def test_share_thunks_pass_the_name(self):
        target = self.mod.Target()
        thunks = dict([(0x269B120, 0x17BFC70), (0x369D2A0, 0x2F42AB0), (0x4E36670, 0x47BB580)])
        starts = set(w["start"] for w in self.doc["windows"] if "Share" in w["symbol"])
        self.assertEqual(starts, set(thunks.values()))
        for thunk, body in thunks.items():
            code = target.read(thunk, 17)
            self.assertEqual(code[:3], bytes.fromhex("488d15"))
            name = thunk + 7 + int.from_bytes(code[3:7], "little", signed=True)
            self.assertEqual(code[7:12], bytes.fromhex("b905000000"))
            self.assertEqual(target.read(name, 5), b"Share")
            self.assertEqual(code[12], 0xE9)
            self.assertEqual(thunk + 17 + int.from_bytes(code[13:17], "little", signed=True), body)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-priv-qty-any-num/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'offline.log', 'plan.json', 'relabel.py', 'sizes.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_each_extent_is_credited_once(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = index["windows"] + [w for s in index["shards"] for w in json.loads((ROOT / s).read_text())["windows"]]
        for w in self.doc["windows"]:
            found = [r for r in rows if r["start"] < w["end"] and w["start"] < r["end"]]
            self.assertEqual([(r["start"], r["end"]) for r in found], [(w["start"], w["end"])])
            pre = "node115-re004-privqty-anynum-" if w["end"] - w["start"] in [640, 275] else "node115-vc15-priv-anynum-"
            self.assertEqual(found[0]["id"], pre + format(w["start"], "x"))


if __name__ == "__main__":
    unittest.main()
