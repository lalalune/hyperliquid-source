"""RE-002. Check all callback placements directly against node #115."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

import capstone as cs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

PACKET = Path("research/work-items/RE-002-node115-blocking-task-callbacks")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def disp(data, offset):
    return struct.unpack_from("<i", data, offset)[0]


class BlockingTaskCallbacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = load_image()
        cls.base, cls.text = cls.im.text_bytes()
        cls.doc = json.loads((ROOT / PACKET / "comparison.json").read_bytes())
        cls.blob = (ROOT / PACKET / "placed.bin").read_bytes()
        cls.records = {r["start"]: r for r in cls.doc["records"]}
        cls.templates = cls.doc["templates"]
        cls.families = cls.doc["families"]
        cls.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        cls.md.detail = True

    def body(self, start):
        _, end = self.im.exact_fde(start)
        return self.text[start-self.base:end-self.base]

    def calls(self, a):
        return Counter(ins.operands[0].imm for ins in self.md.disasm(self.body(a), a)
                       if ins.mnemonic == "call" and ins.bytes[0] == 0xe8)

    def test_tables_and_nonmatching_poll(self):
        self.assertEqual(digest(self.im.blob), TARGET)
        self.assertEqual(self.doc["target_sha256"], TARGET)
        rel = self.im.relative()
        self.assertEqual([len(g["tables"]) for g in self.families], [14, 1, 36])
        for g in self.families:
            self.assertEqual(g["tables"], sorted(s-32 for s, t in rel.items() if t == g["join"]))
            for table in g["tables"]:
                self.assertEqual([rel[table+8*i] for i in range(7)], g["slots"])
                values = struct.unpack_from("<10Q", self.im.blob, self.im.offset(table))
                self.assertEqual(values, (0,)*7+(88, 32, 48))
            self.assertEqual(self.calls(g["output"])[g["stage"]], 1)
            for caller in ("abort", "dealloc", "shutdown", "join", "complete", "poll"):
                self.assertEqual(self.calls(g[caller])[g["cell"]], 1)
            for helper in ("cancel", "complete"):
                self.assertEqual(self.calls(g["poll"])[g[helper]], 1)
            self.assertEqual(self.calls(g["shutdown"])[g["cancel"]], 1)
            shutdown = g["shutdown"]
            jumps = [(ins.address-shutdown, ins.operands[0].imm)
                     for ins in self.md.disasm(self.body(shutdown), shutdown)
                     if ins.mnemonic == "jmp" and ins.bytes[0] == 0xe9]
            self.assertEqual(jumps, [(106, g["complete"])])
            for caller, count in (("guard", 2), ("cancel", 4), ("cell", 2),
                                  ("poll", 3), ("complete", 2), ("join", 2)):
                self.assertEqual(self.calls(g[caller])[g["stage"]], count)
            self.assertEqual(self.calls(g["cell"])[g["trailer"]], 1)
            self.assertEqual(self.calls(g["poll"])[g["guard"]], 1)
            for other in self.families:
                if other != g:
                    self.assertNotIn(other["cell"], self.calls(g["poll"]))
                    self.assertNotIn(other["stage"], self.calls(g["join"]))
        self.assertEqual(len(self.body(0x3d17070)), 1364)
        self.assertNotIn(0x3d17070, self.records)
        self.assertEqual(set(self.doc["census"]["poll"]["matches"]), {0x2b1f600, 0x5a93140})

    def test_switch_and_data_alternatives(self):
        count = 0
        for g in self.families:
            if "data" not in g:
                continue
            a = g["poll"]
            data = g["data"]
            address = data["addresses"]
            jump = address["106"]
            self.assertEqual(address["297"], g["output"]+218+4+disp(self.body(g["output"]), 218)+34)
            self.assertEqual(address["304"], g["output"]+225+4+disp(self.body(g["output"]), 225)+24)
            self.assertEqual(a+110+disp(self.body(a), 106), jump)
            self.assertEqual(data["cases"], [119, 189, 757, 203])
            entries = struct.unpack_from("<4i", self.im.blob, self.im.offset(jump))
            self.assertEqual([jump+x-a for x in entries], data["cases"])
            inst = {i.address for i in self.md.disasm(self.body(a), a)}
            self.assertTrue(all(jump+x in inst for x in entries))
            for pos, choices in data["alternatives"].items():
                p = int(pos)
                dest = address[pos]
                anchor = jump if p in (297, 469) else min(g["tables"])
                self.assertEqual(min(choices, key=lambda x: abs(x-anchor)), dest)
                for other in set(choices)-{dest}:
                    code = bytearray(self.body(a))
                    struct.pack_into("<i", code, p, other-a-p-4)
                    self.assertFalse(compare(code, self.body(a), [])["raw_equal"])
                    count += 1
        self.assertEqual(count, 40)

    def test_census_and_linkage_controls(self):
        census = self.doc["census"]
        for role, t in self.templates.items():
            code = bytes.fromhex(t["code"])
            self.assertEqual(digest(code), t["sha256"])
            keep = set(range(len(code)))
            for f in t["fields"]:
                p = f["offset"]
                keep.difference_update(range(p-(3 if f["kind"] == 22 else 0), p+4))
            pool = [a for a, b in self.im.fde_ends.items() if b-a == len(code)]
            actual = []
            for a in pool:
                data = self.body(a)
                if all(data[i] == code[i] for i in keep):
                    actual.append(a)
            self.assertEqual(census[role], dict(ordinary=len(keep), extents=len(pool), matches=sorted(actual)))
        kinds = Counter()
        checked = 0
        self.assertEqual(self.body(0x5c9f140)[:14].hex(), "6448833c25a0fbffff000f94c0c3")
        self.assertEqual(disp(self.body(0x5cf9600), 3344), -0x1130)
        for a, record in self.records.items():
            role = record["role"]
            t = self.templates[role]
            fields = t["fields"]
            code = bytearray.fromhex(t["code"])
            native = self.body(a)
            self.assertEqual(record["original"], compare(code, native, fields))
            self.assertTrue(record["original"]["relocation_qualified"])
            for f, edge in zip(fields, record["links"], strict=True):
                p, k = f["offset"], f["kind"]
                kinds[k] += 1
                dest = edge["destination"]
                if edge["via"] == "peers":
                    others = set(census[role]["matches"])-{a}
                    self.assertEqual({x+p+4+disp(self.body(x), p) for x in others}, {dest})
                if k == 22:
                    self.assertEqual(dest, -0x1130)
                    self.assertIn("CONTEXT", f["symbol"])
                    forms = {0x25: "49c7c4", 0x3d: "4d8dbf" if code[p-2] == 3 else "49c7c7", 0x2d: "49c7c5"}
                    self.assertEqual(native[p-3:p].hex(), forms[code[p-1]])
                elif k == 23:
                    self.assertIn("LOCAL_PANIC_COUNT", f["symbol"])
                    self.assertEqual(dest, -0x460+f["addend"])
                    if f["addend"] == 0:
                        self.assertEqual(code[p-5:p].hex(), "6448ff0c25")
                    else:
                        self.assertEqual((f["addend"], code[p-4:p].hex(), code[p+4]), (8, "64c60425", 0))
                value = dest if k in (22, 23) else dest-a-p-4
                self.assertEqual(value, disp(native, p))
                changed = bytearray(native)
                struct.pack_into("<i", changed, p, value+8)
                result = compare(changed, native, [])
                self.assertFalse(result["relocation_qualified"])
                self.assertEqual(edge["shifted_errors"], result["raw_difference_offsets"])
            broken = bytearray(native)
            for p in range(len(native)):
                broken[p] ^= 1
                self.assertNotEqual(broken, native)
                broken[p] ^= 1
                checked += 1
        self.assertEqual(kinds, {2: 112, 4: 87, 9: 204, 22: 16, 23: 26})
        self.assertEqual(checked, 10378)

    def test_registry_preserves_prior_sources(self):
        db = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        prior = json.loads((ROOT / PACKET / "previous.json").read_bytes())
        rows = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        self.assertEqual(digest(self.blob), "3dbe1ec1fc40f4dff10f209f6dfff6ab019a1e3d1edac10eb80657cc14c7575d")
        n = initial = new = 0
        for i, (a, r) in enumerate(self.records.items()):
            w = rows[a]
            self.assertEqual(w["id"], r["id"])
            self.assertIn(w["dependency"], ("vendored-crates", "rust-core"))
            self.assertNotIn("relocations", w)
            self.assertEqual(w["placement"], dict(path=str(PACKET / "comparison.json"), pointer=["records", i]))
            self.assertEqual(w["source"]["path"], str(PACKET / "placed.bin"))
            self.assertEqual(w["source"]["offset"], n)
            native = self.body(a)
            self.assertEqual(self.blob[n:n+len(native)], native)
            self.assertEqual(r["source_body_sha256"], digest(native))
            self.assertEqual(w["source"]["body_sha256"], digest(native))
            n += len(native)
            initial += r["original"]["raw_equal_bytes"]
            if r["prior_index"] is None:
                self.assertEqual(w["component"], "foundation")
                new += len(native)
                continue
            j = r["prior_index"]
            old = prior[j]
            self.assertEqual(w["prior_candidate"], dict(path=str(PACKET / "previous.json"), pointer=[j]))
            for key in ("id", "component", "target_body_sha256", "start", "end", "dependency"):
                self.assertEqual(old[key], w[key])
            s = old["source"]
            earlier = bytes.fromhex((ROOT / s["path"]).read_text())
            self.assertEqual(earlier[s["offset"]:s["offset"]+len(native)].hex(), self.templates[r["role"]]["code"])
        self.assertEqual((n, initial, new, len(prior), len(self.records)), (10378, 8685, 9773, 5, 24))


if __name__ == "__main__":
    unittest.main()
