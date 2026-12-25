"""RE-005 #3912, Linux node #115. Startup pollers and cache cleanup."""
from collections import Counter
import copy
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-helper-startup-gate"
SPEC = importlib.util.spec_from_file_location("startup_gate_replay", PACKET / "verify.py")
replay = importlib.util.module_from_spec(SPEC)
saved = sys.path[:]
try:
    SPEC.loader.exec_module(replay)
finally:
    sys.path[:] = saved
cache, gate = replay.cache, replay.typed_gate


class StartupGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = replay.Capture()
        cls.compiled = cache.compiler(None, False)
        cls.report, cls.calls, cls.drops = replay.analyze(cls.c, cls.compiled)
        cls.rust = gate.load()["functions"]
        _, constants = gate.linked(cls.c, cls.rust["build_set"], gate.INIT)
        cls.keys = gate.members(cls.c, constants)

    @classmethod
    def tearDownClass(cls):
        cls.c.ops.cache_clear()
        del cls.c

    def test_authenticated_replay(self):
        for path, data in replay.files(self.report, self.calls, self.drops).items():
            self.assertEqual(data, path.read_bytes(), path)
        self.assertEqual([self.report["fdes"][a]["bytes"] for a in replay.POLLS], [22372, 22239])
        self.assertEqual([self.report["fdes"][a]["instructions"] for a in replay.POLLS], [3833, 3815])
        self.assertEqual(len(self.calls.splitlines())-1, 733)
        self.assertEqual(self.report["whole"]["equal_at_same_offset"], 2919)
        self.assertEqual(self.report["whole"]["identical_aligned_instructions"], 2151)

    def test_displacement_candidates_and_negative_neighbor(self):
        refs = self.report["cross_references"]
        self.assertEqual((refs["total"], len(refs["references"]), len(refs["rejected"])), (49,34,15))
        self.assertEqual(sum(v == gate.STATIC-8 for _,_,_,v in refs["rejected"]), 12)
        targets = Counter(t for _,_,_,t in refs["references"])
        self.assertEqual([targets[t] for t in replay.POLLS+replay.VAULTS+replay.DRIVERS], [2,2,6,6,3,3])
        self.assertEqual(refs["relative_pointers"], [])

    def test_roles_and_pending_controls(self):
        info = self.report["states"]
        a, b, e, f, child = info["tables"]
        self.assertEqual((len(a),len(b)), (10,11))
        self.assertEqual(set(b)-set(a), {0x1ac8})
        self.assertEqual(child[0x18]["source"], b[0x1ac8]["source"])
        for i, (table, poll) in enumerate(((e,a),(f,b))):
            bad = copy.deepcopy(table[0x21a])
            bad["targets"][3] = bad["targets"][4]
            with self.assertRaisesRegex(ValueError, "wrong executor resume"):
                replay.states.callers(self.c, i, bad, poll[0x71])
        wrong = copy.deepcopy(child[0x18])
        wrong["source"] = b[0x13f8]["source"]
        with self.assertRaisesRegex(ValueError, "outcome states"):
            replay.states.outcome(self.c, a, b, wrong)

    def test_panic_arms_cannot_swap(self):
        original = self.c.slots
        def swapped(table, count):
            values = original(table,count)
            if table == 0x6041ec:
                values[1], values[2] = values[2], values[1]
            return values
        with patch.object(self.c, "slots", swapped):
            with self.assertRaisesRegex(ValueError, "resume panic"):
                replay.states.dispatch(self.c, replay.POLLS[0])

    def test_guard_and_synthetic_cases(self):
        g = self.report["guard"]
        self.assertEqual((g["instructions"],g["identical"],len(g["calls"]),len(g["branch_indices"])),
                         (228,109,13,20))
        self.assertEqual(len(set(gate.probes(self.keys))), 807)
        for row in self.report["rust"]["matrices"]:
            self.assertEqual(row["bytes"]*8, 413184)
            self.assertEqual(row["nonmember"], 1)
            self.assertEqual(row["visits"], {1:1,2:1,3:1,4:1,5:1,6:802})
            self.assertEqual(row["iterator_sites"], 49)
        for key, fixed in (("initializer",1271),("iterator",518)):
            self.assertEqual(self.report["rust"][key]["equal_non_relocation_bytes"], fixed)

    def test_fifth_key_and_every_simd_lane_matter(self):
        for start in gate.GATES:
            m = gate.setup(self.c,self.keys)
            m.memory.statics[gate.STATIC+16] = 4
            self.assertFalse(gate.walk(m,start,self.keys[-1],set())[0])
            m = gate.setup(self.c,self.keys)
            # In the static interpreter only, change cmp eax, 0xffff to 0xfffe.
            self.assertEqual(self.c.data(start+0xde, 2), bytes.fromhex("3dff"))
            m.patches[start+0xdf] = 0xfe
            self.assertFalse(gate.walk(m,start,self.keys[0],set())[0])
            for byte in (0,16):
                changed = bytearray(self.keys[0])
                changed[byte] ^= 1
                self.assertTrue(gate.walk(m,start,changed,set())[0])

    def test_wrong_literal_or_iterator_binding_fails(self):
        obj = copy.deepcopy(self.rust["build_set"])
        keys = [f for f in obj["fields"] if "constant" in f]
        keys[0]["constant"] = keys[-1]["constant"]
        with self.assertRaisesRegex(ValueError, "wrong static member"):
            gate.linked(self.c, obj, gate.INIT)
        functions = copy.deepcopy(self.rust)
        functions["advance"]["fields"][0]["section"] = ".text."+functions["startup"]["symbol"]
        with self.assertRaisesRegex(ValueError, "iterator binding"):
            gate.loops(self.c,functions)

    def test_only_accepted_unplaced_fields(self):
        candidates = cache.candidates(self.drops)["windows"]
        self.assertEqual(len(candidates),4)
        self.assertEqual(sum(row["end"]-row["start"] for row in candidates),1688)
        for item,row in zip(candidates,self.drops["records"]):
            self.assertEqual(item["dependency"], "rust-core")
            self.assertEqual(item["source"]["offset"], row["source_offset"])
            self.assertEqual(item["source"]["body_sha256"], row["source_body_sha256"])
            self.assertEqual(len(row["relocations"]),16)
            self.assertTrue(row["comparison"]["relocation_qualified"])
            code, entry = self.compiled[row["role"]]
            for field in row["relocations"]:
                pos = field["offset"]
                self.assertEqual(code[pos:pos+4],bytes(4))
            changed = bytes([code[0]^1])+code[1:]
            with self.assertRaisesRegex(ValueError, "fixed byte mismatch"):
                cache.bind(self.c,row["role"],0,changed,entry)
        self.assertEqual(sum(r["comparison"]["equal_non_relocation_bytes"]
                             for r in self.drops["records"]),1432)

    def test_cache_frames_and_copy_lengths(self):
        for index,site in enumerate(self.drops["callers"]):
            self.assertEqual(len(site["sites"]), 9)
            self.assertEqual(len(site["parent_calls"]), 2)
            self.assertEqual([row[1] for row in site["constructors"]],
                             ["info_handler_user_role_cache", "info_handler_small_vault_summaries",
                              "info_handler_outcome_meta_cache"])
            offsets = self.report["states"]["tables"][index]
            self.assertIn(0xcd0+0x709, offsets)
            self.assertIn(0xcd0+0x728, offsets)
            self.assertIn(0xcd0+0xe12, offsets)
        refs = self.report["cross_references"]["references"]
        changed = [r for r in refs if r[1] != 0x2aab8da]
        with self.assertRaisesRegex(ValueError, "cache caller census"):
            cache.neighbors(self.c,changed,0)

    def test_same_bytes_do_not_imply_same_call(self):
        code, entry = self.compiled["driver"]
        wrong = copy.deepcopy(entry)
        field = next(f for f in wrong["fields"] if f["type"] == cache.TYPES["Vault"])
        field["type"] = "<vault::Users as core::ops::drop::Drop>::drop"
        with self.assertRaisesRegex(ValueError, "drop target"):
            cache.bind(self.c,"driver",0,code,wrong)
        wrong = copy.deepcopy(entry)
        wrong["fields"][0]["offset"] += 1
        with self.assertRaisesRegex(ValueError, "unplaced call field"):
            cache.bind(self.c,"driver",1,code,wrong)


if __name__ == "__main__":
    unittest.main()
