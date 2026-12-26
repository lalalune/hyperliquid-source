"""RE-009 #3923. Replay the saved object excerpts directly against node #115."""
import csv
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-locus-parallel"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, compare_data, digest, sections


class LocusParallel115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.sections = {s["name"]:s for s in sections(cls.image)}

    @classmethod
    def read(cls, section, address, length):
        s = cls.sections[section]
        relative = address-s["address"]
        if not 0 <= relative <= s["size"]-length:
            raise ValueError("outside section")
        start = s["offset"]+relative
        return cls.image[start:start+length]

    def test_identity_and_manifest(self):
        self.assertEqual(self.doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(digest(self.image),self.doc["target_sha256"])
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'tables.bin', 'witnesses.bin', 'records.json', 'offline.log', 'build.py', 'check_locus.py', 'nested.rs', 'parallel.rs', 'tests.rs', 'fields.tsv'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            checksum, path = line.split(None,1)
            self.assertEqual(digest((PACKET/path).read_bytes()),checksum,path)

    def test_visitor_and_callback(self):
        blob = (PACKET / "bodies.bin").read_bytes()
        records = self.doc["records"]
        self.assertEqual([(r["start"],r["end"]) for r in records],
                         [(0x3d2a000,0x3d2a522),(0x3ddbda0,0x3ddbe37)])
        self.assertEqual([r["bindings"][-1]["dest"] for r in records],["0x3ddbda0","0x3ebe3f0"])
        for r in records:
            va, off = r["start"],r["source_offset"]
            original = self.read(".text",va,r["end"]-va)
            body = blob[off:off+len(original)]
            self.assertEqual(digest(body),r["source_body_sha256"])
            self.assertEqual(digest(original),r["target_body_sha256"])
            rel = r["relocations"]
            self.assertEqual(compare(body,original,rel),r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertFalse(r["comparison"]["raw_equal"])
            self.assertEqual(r["peers"]["equal_fixed"],[hex(va)])
            self.assertEqual(r["unwind_differences"],[])
            self.assertFalse(compare(body,original,rel[1:])["relocation_qualified"])
            self.assertFalse(compare(bytes([body[0]^1])+body[1:],original,rel)["relocation_qualified"])
            for field, binding in zip(rel,r["bindings"],strict=True):
                k = field["offset"]
                self.assertEqual((k,field["width"],field["addend"]), (binding["offset"],4,-4))
                dest = int(binding["dest"],16)
                self.assertEqual(va+k+4+struct.unpack_from("<i",original,k)[0],dest)
                redirected = bytearray(original)
                redirected[k] ^= 1
                self.assertTrue(compare(body,redirected,rel)["relocation_qualified"])
                self.assertNotEqual(va+k+4+struct.unpack_from("<i",redirected,k)[0],dest)

    def test_table_roles_and_corruption(self):
        blob = (PACKET / "tables.bin").read_bytes()
        rela = self.sections[".rela.dyn"]
        data = self.read(".rela.dyn",rela["address"],rela["size"])
        dynamic = {slot:(info&0xffffffff,add) for slot,info,add in struct.iter_unpack("<QQq",data)}
        tables = {t["address"]:t for t in self.doc["tables"]}
        self.assertEqual(len(tables),67)
        for addr, visit, create in [(0x644b2d0,0x3d2a000,0x3d29f50),(0x64a8160,0x3d2a000,0x3d29f50),
                                    (0x6479380,0x43037c0,0x4303730)]:
            record = tables[addr]
            off = record["offset"]
            body = blob[off:off+40]
            self.assertEqual(body,struct.pack("<5Q",0,128,8,0,0))
            rel = record["relocations"]
            original = self.read(".data.rel.ro",addr,40)
            self.assertEqual(compare_data(body,original,rel,dynamic,addr),record["comparison"])
            self.assertEqual([(r["offset"],r["addend"]) for r in rel],[(24,visit),(32,create)])
            for wrong in [rel[:1], [dict(rel[0],addend=create),dict(rel[1],addend=visit)]]:
                with self.assertRaises(ValueError):
                    compare_data(body,original,wrong,dynamic,addr)

    def test_nested_paths_and_profile_boundaries(self):
        groups = {}
        for row in csv.DictReader((PACKET/"fields.tsv").read_text().splitlines(),delimiter="\t"):
            group = groups.setdefault(row["group"],[])
            self.assertEqual(int(row["ordinal"]),len(group))
            group.append(row["tag"])
        def leaves(tag):
            if tag.isdecimal():
                return 1
            return sum(leaves(child) for child in groups[tag])
        self.assertEqual((groups["locus"][2],groups["spot"][0],groups["meta"][11]),("spot","meta","child"))
        self.assertEqual(leaves("locus"),83)
        self.assertEqual(self.doc["controls"]["swapped_context"]["comparison"]["non_relocation_difference_offsets"],
                         [164,184])
        self.assertEqual(self.doc["controls"]["only_16"]["length"],1377)
        residual = self.doc["profile_residuals"]
        self.assertEqual((residual["fields_callback"]["length"],residual["rayon_visit_locus"]["length"]),(86,1023))
        witnesses = (PACKET/"witnesses.bin").read_bytes()
        for row in self.doc["witnesses"].values():
            size, off = row["comparison"]["bytes"], row["offset"]
            body = witnesses[off:off+size]
            self.assertEqual(digest(body),row["source_body_sha256"])
            target = self.read(".text",row["start"],size)
            self.assertEqual(compare(body,target,row["relocations"]),row["comparison"])
            self.assertTrue(row["comparison"]["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
