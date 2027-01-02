"""Compiler-free checks of the MultiSig precheck ET_REL, call sites and unwind evidence."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-precheck-bodies"
NODE = ROOT / "artifacts/node/115/hl-node"
spec = importlib.util.spec_from_file_location("precheck_bodies_115", PACKET / "verify.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class ObjectTests(unittest.TestCase):
    def test_owner_offsets_and_actual_relocations(self):
        data = (PACKET / "precheck.bin").read_bytes()
        obj = check.unwind.Object(data)
        doc = json.loads((PACKET / "comparison.json").read_text(encoding='utf-8'))
        self.assertEqual(doc["object_sha256"], check.digest(data))
        self.assertEqual(doc["vectors_sha256"], check.digest(check.VECTORS.read_bytes()))
        self.assertEqual(doc["helpers_sha256"], check.digest((PACKET / "helpers.json").read_bytes()))
        self.assertEqual(len(doc["records"]), 2)
        windows = check.candidate(doc)["windows"]
        for i, row in enumerate(doc["records"]):
            code, rels, _, at = check.function(obj, row["name"])
            self.assertEqual((row["source_offset"],row["source_body_sha256"]), (at,check.digest(code)))
            self.assertEqual((row["start"],row["end"]), ((0x4d90ee0,0x4d915b7),(0x4d915c0,0x4d91c97))[i])
            self.assertEqual(len(code), 1751)
            self.assertEqual(len(rels), 14)
            self.assertEqual(row["relocations"], [
                dict(offset=p,width=4,kind=k,addend=a) for p,k,a,_ in rels])
            self.assertEqual(windows[i]["relocations"]["pointer"], ["records",i,"relocations"])
            for pos, kind, add, _ in rels:
                self.assertIn(kind,(4,9))
                self.assertEqual(add,-4)
                self.assertEqual(code[pos:pos+4],bytes(4))


@unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1<<20, "node #115 ELF unavailable")
class TargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = check.Node()
        cls.data = (PACKET/"precheck.bin").read_bytes()
        cls.obj = check.unwind.Object(cls.data)

    def test_full_records(self):
        actual = check.evaluate(self.node,self.data)
        stored = json.loads((PACKET/"comparison.json").read_text(encoding='utf-8'))
        for key,value in actual.items():
            self.assertEqual(check.encode(value),check.encode(stored[key]))
        self.assertEqual(len(check.cases(self.node).splitlines()),138)

    def test_wrong_twin_and_displaced_branches(self):
        for twin, other in zip(check.TWINS,reversed(check.TWINS)):
            name, start, *_ = twin
            b, r, _, _ = check.function(self.obj,name)
            target = self.node.body_at(start)
            with self.assertRaises(ValueError):
                check.bindings(twin,b,self.node.body_at(other[1]),r)
            for ins in check.instructions(b).values():
                if ins.op in ("jmp","jcc"):
                    changed = check.corrupt(b,ins.next-1)
                    self.assertFalse(check.compare(changed,target,check.admission.masks(r))["relocation_qualified"])

    def test_retarget_actual_rela_and_damage_lsda(self):
        for twin in check.TWINS:
            _, _, place, _ = check.function(self.obj,twin[0])
            section, _ = place
            bad = bytearray(self.data)
            # Swap the symbol index on the signer-class call for that of memcmp.
            pos = self.obj.rela[section][4]
            symbol, = struct.unpack_from("<I",bad,pos+24+12)
            struct.pack_into("<I",bad,pos+12,symbol)
            with self.assertRaisesRegex(ValueError,"RELA"):
                check.record(self.node,twin,check.unwind.Object(bytes(bad)))
            self.obj.frame(*place)
            sh, at, *_ = self.obj._sites[place]
            table, off = self.obj.place(self.obj.relocations(sh)[at+17])
            for delta in (14,34,39):
                damaged = check.corrupt(self.data,self.obj.sh[table][4]+off+delta)
                with self.assertRaises(ValueError):
                    check.record(self.node,twin,check.unwind.Object(damaged))


if __name__ == "__main__":
    unittest.main()
