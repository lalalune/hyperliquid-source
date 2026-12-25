"""RE-002 #11390: multi-slot alloc/std trait-object vtables registered as data windows."""
import hashlib
import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-node115-lib-multi-method-vtables"
SHARD = "research/data-windows/dep-lib-multi-method-vtables.json"
P = runpy.run_path(str(HERE / "packet.py"))


class LibMultiMethodVtables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.shard, cls.log = P["render"]((HERE / "records.json").read_text())

    def test_committed_outputs_reproduce(self):
        saved = (HERE / "records.json").read_text()
        self.assertEqual(saved, P["as_recorded"](self.records, saved))
        # Only a user without a window may gain one; another owner or another site still differs.
        for key in ("window", "site"):
            doc = json.loads(self.records)
            next(u for f in doc["data"] for u in f["users"] if u["window"])[key] = "other"
            self.assertNotEqual(saved, P["as_recorded"](json.dumps(doc), saved))
        self.assertEqual((ROOT / SHARD).read_text(), self.shard)
        self.assertEqual((HERE / "offline.log").read_text(), self.log)

    def test_summary(self):
        s = json.loads(self.records)["summary"]
        self.assertEqual((s["new_windows"], s["new_bytes"], s["already_registered"]), (110, 4848, 3))
        self.assertEqual(sorted(s["new_by_kind"].values()), [10, 10, 13, 29, 48])

    def test_registry_pins_and_windows(self):
        reg = json.loads((ROOT / "research/data-windows.json").read_bytes())
        self.assertEqual(reg["shards"].count(SHARD), 1)
        for name in ("records.json", "probe.o", "probe-cgu1.o"):
            path = HERE / name
            self.assertEqual(reg["evidence_sha256"][path.relative_to(ROOT).as_posix()],
                             hashlib.sha256(path.read_bytes()).hexdigest())
        for w in json.loads(self.shard)["data_windows"]:
            obj = (ROOT / w["source"]["path"]).read_bytes()
            src = obj[w["source"]["offset"]: w["source"]["offset"] + w["size"]]
            self.assertEqual(hashlib.sha256(src).hexdigest(), w["target_body_sha256"])
            self.assertIn(w["dependency"], ("rust-alloc", "rust-std"))

    def test_each_target_vtable_credited_once(self):
        addrs = [d["address"] for d in json.loads(self.records)["data"]]
        self.assertEqual(len(addrs), len(set(addrs)))

    def test_string_writer_consumers(self):
        tables = {int(r["address"], 16): r for r in json.loads(self.records)["data"]}
        sites = (
            (0x159B4AF, 0x63FF978, "node115-harness-units-159b470"),
            (0x159DD23, 0x63FF978, "node115-hyper-client-objects-159d600"),
            (0x2A65543, 0x6446FA8, "node115-hyper-client-objects-2a64e20"),
        )
        with P["TARGET"].open("rb") as stream:
            text = P["ELFFile"](stream).get_section_by_name(".text")
            for site, target, window in sites:
                table = tables[target]
                self.assertEqual((table["self"], table["trait"], table["size"]),
                                 ("alloc::string::String", "core::fmt::Write", 48))
                self.assertEqual([s["offset"] for s in table["slots"]], [0, 24, 32, 40])
                self.assertIn({"site": hex(site), "component": "foundation", "window": window},
                              table["users"])
                stream.seek(text["sh_offset"] + site - text["sh_addr"])
                insn = stream.read(7)
                self.assertEqual(insn[:3], bytes.fromhex("48 8d 05"))
                self.assertEqual(site + 7 + int.from_bytes(insn[3:], "little", signed=True), target)
                altered = insn[:3] + bytes([insn[3] ^ 1]) + insn[4:]
                self.assertEqual(P["lea_xrefs"](altered, site, target, target + 1), {})

    def test_every_slot_has_a_basis(self):
        for d in json.loads(self.records)["data"]:
            self.assertTrue(all(s["basis"] for s in d["slots"]))
            self.assertEqual(len(d["slots"]), len(d["relocations"]))


if __name__ == "__main__":
    unittest.main()
