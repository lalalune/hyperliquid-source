"""RE-012 packet: node #115 profiled RwLock users 0x4fcac10, 0x4fc4e60, 0x4fc62e0, 0x4fc6ad0, 0x4fc3dc0, 0x4fc92c0, 0x4fc4770, 0x4fc99a0, 0x4fcb590."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-node-runtime-profiled-locks-wave34"
SPEC = importlib.util.spec_from_file_location("node_runtime_profiled_locks_wave34_compare", PACKET / "compare.py")
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


class NodeRuntimeProfiledLocksWave34(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = json.loads((PACKET / "model.json").read_text())["models"]
        cls.stored = json.loads((PACKET / "result.json").read_text())["results"]
        cls.fresh = [COMPARE.compare(m, c) for m, c in zip(cls.models, COMPARE.CASES["cases"])]

    def test_freeze_references_in_instruction_order(self):
        # SequenceMatcher pairs three identical call spellings with the
        # wrong cleanup sites. Pair operands without looking at destinations.
        import struct
        import capstone as cs
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

        def references(code):
            decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            decoder.detail = True
            end = 0
            for ins in decoder.disasm(code, 0):
                end += ins.size
                if any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in ins.operands):
                    # With an operand-size prefix Capstone 5 can report a
                    # two-byte displacement. Check the encoded span instead.
                    self.assertEqual(ins.modrm & 0xC7, 5)
                    self.assertEqual(ins.disp_offset, ins.modrm_offset + 1)
                    self.assertEqual((ins.imm_offset or ins.size) - ins.disp_offset, 4)
                    yield ins.address + ins.disp_offset, ins.mnemonic, "rip"
                elif ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
                    self.assertEqual(ins.imm_size, 4)
                    yield ins.address + ins.imm_offset, ins.mnemonic, "direct"
            self.assertEqual(end, len(code))

        va = 0x4FCB590
        index, = (i for i, r in enumerate(self.stored) if int(r["address"], 16) == va)
        model = self.models[index]
        case = COMPARE.CASES["cases"][index]
        node = COMPARE.pl02.Node()
        target = node.func(va, len(bytes.fromhex(model["lsda"])))[0]
        source = bytes.fromhex(model["body"])
        self.assertEqual((len(source), len(target)), (2261, 2248))
        src, dst = list(references(source)), list(references(target))
        self.assertEqual((len(src), len(dst)), (70, 70))
        corrections = {}
        for a, b, r, prior in zip(src, dst, model["rel"], self.stored[index]["fields"], strict=True):
            self.assertEqual((a[0], a[1:]), (r["offset"], b[1:]))
            self.assertEqual(a[2], {2: "rip", 4: "direct", 9: "rip"}[r["kind"]])
            displacement, = struct.unpack_from("<i", target, b[0])
            addr = va + b[0] + displacement - r["addend"]
            resolved = node.rel.get(addr, addr) if r["kind"] == 9 else addr
            if "data" in r:
                data = bytes.fromhex(r["data"])
                self.assertEqual(node.read(addr, len(data)), data)
            else:
                self.assertIsInstance(resolved, int, hex(va + b[0]))
                self.assertEqual(COMPARE.bindings(case, r["symbol"]), [hex(resolved)], hex(va + b[0]))
            if b[0] != prior["node_offset"]:
                corrections[a[0]] = (b[0], resolved)
        self.assertEqual(corrections, {
            1474: (1465, 0x64F06C0),  # sampler MODE
            1966: (1953, 0x5BB5650),  # RawMutex::unlock_slow
            1974: (1961, 0x1680CAB),  # panic_in_cleanup
            2043: (2030, 0x5BB35F0),  # RawRwLock::unlock_exclusive_slow
        })

    def test_rebuild_checks_the_symbol_mapping_and_the_full_model(self):
        import copy
        original = self.models
        fresh = copy.deepcopy(original)
        old = next(r['symbol'] for m in fresh for r in m['rel']
                   if 'RawRwLock19lock_exclusive_slow' in r['symbol'])
        replacement = old[:-17] + '0123456789abcdefE'
        sites = [r for m in fresh for r in m['rel'] if r['symbol'] == old]
        self.assertGreater(len(sites), 1)
        for r in sites:
            r['symbol'] = replacement
        self.assertEqual(COMPARE.check_rebuild(fresh, original), 1)
        sites[-1]['symbol'] = old
        with self.assertRaises(SystemExit):
            COMPARE.check_rebuild(fresh, original)
        sites[-1]['symbol'] = replacement
        for key, bad in [('offset', sites[0]['offset'] + 1), ('kind', 0), ('addend', 0),
                         ('symbol', replacement.replace('exclusive', 'different'))]:
            with self.subTest(key=key), self.assertRaises(SystemExit):
                changed = copy.deepcopy(original)
                next(r for m in changed for r in m['rel'] if r['symbol'] == old)[key] = bad
                COMPARE.check_rebuild(changed, original)
        for key in ('body', 'lsda', 'cfi', 'augmentation'):
            with self.subTest(key=key), self.assertRaises(SystemExit):
                changed = copy.deepcopy(original)
                changed[0][key] += '0'
                COMPARE.check_rebuild(changed, original)

    def test_rebuild_checks_pool_contents_and_anonymous_destinations(self):
        import copy
        for key in ('data', 'symbol'):
            changed = copy.deepcopy(self.models)
            field = next(r for m in changed for r in m['rel'] if r['symbol'].startswith('.LCPI'))
            field[key] += '0'
            with self.subTest(key=key), self.assertRaises(SystemExit):
                COMPARE.check_rebuild(changed, self.models)
        changed = copy.deepcopy(self.models)
        for m in changed:
            for r in m['rel']:
                if r['symbol'].startswith('anon.') and '.3.llvm.' in r['symbol']:
                    r['symbol'] = r['symbol'].replace('.3.llvm.', '.999.llvm.')
        with self.assertRaises(SystemExit):
            COMPARE.check_rebuild(changed, self.models)

    def test_manifest(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            if not line.strip():
                continue
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)
            entries.append(name)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            ['README.md', 'bodies.bin', 'callers.py', 'cases.json', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/lib.rs', 'harness/src/chainreads.rs', 'harness/src/counted.rs', 'harness/src/freezes.rs', 'harness/src/installs.rs', 'harness/src/l1map.rs', 'harness/src/l1reads.rs', 'harness/src/lock.rs', 'harness/src/main.rs', 'harness/src/model.rs', 'harness/src/reads.rs', 'harness/src/tests.rs', 'harness/src/tracker.rs', 'harness/src/writes.rs', 'model.json', 'offline.log', 'records.json', 'result.json'],
        )
        self.assertEqual(len(entries), 26)

    def test_replay(self):
        self.assertEqual(self.fresh, self.stored)
        body, rec = COMPARE.records(self.models, self.fresh)
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), body)
        self.assertEqual(json.loads((PACKET / "records.json").read_text()), rec)

    def test_numbers(self):
        r = self.stored[0]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["target_insns"], r["equal_insns"]), (1283, 1283, 269, 268))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["bound_fields_disagree"]), (36, 36, []))
        self.assertTrue(r["cfi_equal"])
        self.assertFalse(r["lsda_equal"])
        self.assertEqual(r["masked_differing_bytes"], 60)
        self.assertEqual([b[0] for b in r["insn_blocks"]], ["delete", "insert"])
        r = self.stored[1]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["target_insns"], r["equal_insns"]), (2335, 2335, 527, 527))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (44, 44, 0))
        self.assertTrue(r["cfi_equal"] and r["lsda_equal"] and r["augmentation_equal"])
        self.assertEqual(r["insn_blocks"], [])
        r = self.stored[2]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"]), (2017, 2017, 432, 432))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (47, 47, 0))
        self.assertTrue(r["cfi_equal"] and r["lsda_equal"])
        r = self.stored[3]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"]), (1985, 1985, 427, 428))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (47, 47, 12))
        self.assertTrue(r["cfi_equal"] and r["lsda_equal"])
        r = self.stored[4]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"]), (2470, 2470, 494, 494))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (50, 50, 0))
        self.assertTrue(r["cfi_equal"] and r["lsda_equal"] and r["augmentation_equal"])
        self.assertEqual(r["insn_blocks"], [])
        r = self.stored[5]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"]), (1759, 1759, 367, 369))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (51, 51, 68))
        self.assertTrue(r["cfi_equal"] and r["lsda_equal"] and r["augmentation_equal"])
        self.assertEqual([b[0] for b in r["insn_blocks"]], ["delete", "insert", "delete", "insert"])
        r = self.stored[6]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"]), (1766, 1770, 347, 350))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (38, 38, 522))
        self.assertTrue(r["augmentation_equal"])
        self.assertFalse(r["cfi_equal"] or r["lsda_equal"])
        self.assertEqual([b[0] for b in r["insn_blocks"]], ["replace"])
        r = self.stored[7]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"]), (2075, 2075, 370, 370))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], r["masked_differing_bytes"]), (36, 36, 0))
        self.assertTrue(r["cfi_equal"] and r["lsda_equal"] and r["augmentation_equal"])
        self.assertEqual(r["insn_blocks"], [])
        r = self.stored[8]
        self.assertEqual((r["target_bytes"], r["model_bytes"], r["equal_insns"], r["target_insns"], r["model_insns"]), (2248, 2261, 355, 443, 443))
        self.assertEqual((r["relocation_fields"], r["bound_fields_agree"], len(r["bound_fields_disagree"])), (70, 66, 3))
        self.assertEqual([f["offset"] for f in r["fields"] if f["node_offset"] is None], [1474])
        self.assertFalse(r["cfi_equal"] or r["lsda_equal"])

    def test_changed_model_rejected(self):
        for m, c, want in zip(self.models, COMPARE.CASES["cases"], self.stored):
            bad = dict(m, body=("cc" + m["body"][2:]))
            self.assertNotEqual(COMPARE.compare(bad, c), want)

    def test_registered_as_candidate(self):
        shard = json.loads((ROOT / "research/byte-windows/node-runtime-profiled-locks-wave34.json").read_text())
        v, x, z, m, f = [w.get("prior_candidate") or w for w in shard["windows"]]
        self.assertIn("unmatched extent-mismatch candidate", f["label"])
        self.assertEqual(f["comparison_mode"], "extent-mismatch")
        self.assertNotIn("relocations", f)
        self.assertEqual((f["start"], f["end"], f["source"]["offset"], f["source"]["length"]),
                         (0x4fcb590, 0x4fcbe58, 1283 + 2335 + 2017 + 1985 + 2470 + 1759 + 1770 + 2075, 2261))
        self.assertNotIn("unmatched", m["label"])
        self.assertEqual((m["start"], m["end"], m["source"]["offset"], m["relocations"]["pointer"]),
                         (0x4fc99a0, 0x4fca1bb, 1283 + 2335 + 2017 + 1985 + 2470 + 1759 + 1770, ["records", 7, "relocations"]))
        # 0x4fc4770 (k) was upgraded to matched in re-012-node115-counted-pool-read.json
        cpr = json.loads((ROOT / "research/byte-windows/re-012-node115-counted-pool-read.json").read_text())["windows"]
        k = next(r for r in cpr if r["start"] == 0x4fc4770)
        self.assertNotIn("unmatched", k["label"])
        self.assertEqual((k["start"], k["end"]), (0x4fc4770, 0x4fc4e56))
        # 0x4fc92c0 (q) was upgraded to matched in re-012-node115-state-value-reads.json
        svr = json.loads((ROOT / "research/byte-windows/re-012-node115-state-value-reads.json").read_text())["windows"]
        q = next(r for r in svr if r["start"] == 0x4fc92c0)
        self.assertNotIn("unmatched", q["label"])
        self.assertEqual((q["start"], q["end"]), (0x4fc92c0, 0x4fc999f))
        self.assertNotIn("unmatched", z["label"])
        self.assertEqual((z["start"], z["end"], z["source"]["offset"]), (0x4fc3dc0, 0x4fc4766, 1283 + 2335 + 2017 + 1985))
        self.assertNotIn("unmatched", x["label"])
        self.assertEqual((x["start"], x["source"]["offset"]), (0x4fc62e0, 1283 + 2335))
        # 0x4fc6ad0 (y) and 0x4fcac10 (w) were upgraded to matched in re-012-node115-counted-write-map-collect.json
        cwmc = json.loads((ROOT / "research/byte-windows/re-012-node115-counted-write-map-collect.json").read_text())["windows"]
        y = next(r for r in cwmc if r["start"] == 0x4fc6ad0)
        w = next(r for r in cwmc if r["start"] == 0x4fcac10)
        self.assertNotIn("unmatched", y["label"])
        self.assertEqual((y["start"], y["end"]), (0x4fc6ad0, 0x4fc7291))
        self.assertNotIn("unmatched", w["label"])
        self.assertEqual((w["start"], w["end"]), (0x4fcac10, 0x4fcb113))
        self.assertNotIn("unmatched", v["label"])
        self.assertEqual((v["start"], v["end"], v["source"]["offset"]), (0x4fc4e60, 0x4fc577f, 1283))


if __name__ == "__main__":
    unittest.main()
