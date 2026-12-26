"""Structural controls for the partial ABCI catch-up selector (#3923)."""
import copy
import struct
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-catchup-selector-115"
spec = importlib.util.spec_from_file_location("catchup_selector", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class CatchupSelector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.functions, cls.sites = v.load_saved()
        cls.saved = json.loads((PACKET / "records.json").read_bytes())

    def test_expanded_control_has_unequal_extents(self):
        observed, body = v.report(self.target, self.functions, self.sites)
        self.assertEqual(self.saved, observed)
        self.assertEqual(observed["comparison_mode"], "extent-mismatch")
        self.assertIsNone(observed["aligned_bytes"])
        self.assertEqual(len(body), 8036)
        self.assertEqual(observed["target"]["size"], 8099)
        self.assertEqual(observed["target"]["calls"], 170)
        self.assertEqual(observed["compiler"]["calls"], 170)
        self.assertEqual(observed["target"]["instructions"], 1688)
        self.assertEqual(observed["compiler"]["instructions"], 1683)
        self.assertFalse(v.signature(self.functions)["separate_map_inserts"])

    def test_distinct_history_paths(self):
        for key, short in (("target", 0), ("compiler", 5)):
            info = self.saved[key]
            self.assertEqual([(g["count"], g["short"]) for g in info["iterators"]], [(45, short), (46, short)])
            self.assertEqual(len({g["exit"] for g in info["iterators"]}), 2)
            self.assertEqual(len({g["destination"] for g in info["iterators"]}), 2)
        bad = copy.deepcopy(self.saved["target"])
        bad["iterators"][0]["destination"] = v.STEPS[1]
        with self.assertRaisesRegex(ValueError, "history targets"):
            v.validate(bad, True)

    def test_reject_wrong_order_and_count(self):
        for change in ("count", "swap"):
            bad = copy.deepcopy(self.saved["compiler"])
            if change == "count":
                next(r for r in bad["selected"] if r["role"] == "step")["count"] -= 1
            else:
                a, b = [r for r in bad["selected"] if r["role"] in ("save", "link")]
                a["role"], b["role"] = b["role"], a["role"]
            with self.assertRaisesRegex(ValueError, "effect order"):
                v.validate(bad, False)

    def test_reject_changed_call_and_exit(self):
        name = self.saved["compiler_symbol"]
        body, fields = self.functions[name]
        pc = self.saved["compiler"]["iterators"][0]["first"]
        altered = bytearray(body)
        altered[pc + 5] ^= 1
        with self.assertRaises(ValueError):
            v.analyze(bytes(altered), fields)
        bad = [r for r in fields if r[0] != pc + 1]
        with self.assertRaisesRegex(ValueError, "direct call relocation"):
            v.analyze(body, bad)

    def test_both_helper_bodies(self):
        for group in self.saved["compiler"]["iterators"]:
            name = group["destination"]
            body, rel = self.functions[name]
            self.assertEqual(len(body), 74)
            for index in range(len(body)):
                changed = bytearray(body)
                changed[index] ^= 1
                bad = dict(self.functions)
                bad[name] = (bytes(changed), rel)
                with self.assertRaisesRegex(ValueError, "iterator"):
                    v.helper_checks(self.target, bad, self.saved["compiler"])

    def test_crossed_tree_specializations(self):
        groups = self.saved["compiler"]["iterators"]
        helpers = [g["destination"] for g in groups]
        for name, other in (helpers, helpers[::-1]):
            body, fields = self.functions[name]
            crossed = copy.deepcopy(fields)
            crossed[0][3] = self.functions[other][1][0][3]
            bad = dict(self.functions)
            bad[name] = body, crossed
            with self.assertRaisesRegex(ValueError, "iterator specialization"):
                v.helper_checks(self.target, bad, self.saved["compiler"])

    def test_compiler_controls(self):
        controls = json.loads((PACKET / "controls.json").read_bytes())
        self.assertEqual(len(controls["outlined"]["separate_map_inserts"]), 2)
        self.assertEqual(controls["short"]["steps"], [44, 45])
        self.assertEqual(controls["swapped"]["steps"], [46, 45])

    def test_inline_drop_control(self):
        control = json.loads((PACKET / "controls.json").read_bytes())["inline_drop"]
        self.assertEqual((control["size"], control["instructions"], control["calls"]), (8202, 1706, 172))
        self.assertEqual([(g["near"], g["short"]) for g in control["iterators"]], [(45, 0), (46, 0)])
        splits = [r for r in control["replacements"] if r["kind"] == "split"]
        self.assertEqual([(r["old_drop"], r["pad"]) for r in splits], [(0xc96, 0x1dcb), (0x1a28, 0x1d99)])
        self.assertEqual(len({r["tree_symbol"] for r in splits}), 2)
        self.assertEqual({r["placed_sha256"] for r in splits}, {v.sha(self.target.body(0x24738f0, 139))})
        body, fields = self.functions[self.saved["compiler_symbol"]]
        with self.assertRaisesRegex(ValueError, "replacement count"):
            v.replacements(self.target, body, fields, self.sites, inner=True)

    def test_replacement_routes(self):
        rows = self.saved["compiler"]["replacements"]
        self.assertEqual([(r["map_offset"], r["kind"]) for r in rows],
                         [(off, kind) for off in (0x400, 0x3e0) for kind in ("collect", "promote", "split")])
        body, fields = self.functions[self.saved["compiler_symbol"]]
        for row, other in zip(rows, rows[3:] + rows[:3], strict=True):
            bad = copy.deepcopy(self.sites)
            site, = [s for s in bad if s[0] <= row["old_drop"] + 4 < s[0] + s[1]]
            self.assertEqual(site[2:], [row["pad"], 0])
            site[2] = other["pad"]
            with self.assertRaises(ValueError):
                v.replacements(self.target, body, fields, bad)
            site[2:] = [row["pad"], 1]
            with self.assertRaisesRegex(ValueError, "cleanup pad"):
                v.replacements(self.target, body, fields, bad)

    def test_replacement_stores(self):
        body, fields = self.functions[self.saved["compiler_symbol"]]
        code = {i.address: i for i in v.decode(body, 0)}
        for row in self.saved["compiler"]["replacements"]:
            for path in ("normal", "cleanup"):
                pc = row[path][-1]
                store = code[pc]
                self.assertIn("ptr [", store.op_str.split(",")[0])
                bad = bytearray(body)
                bad[pc:pc + store.size] = b"\x90" * store.size
                with self.assertRaisesRegex(ValueError, "install instruction"):
                    v.replacements(self.target, bytes(bad), fields, self.sites)

    def test_split_assignment_sites(self):
        controls = json.loads((PACKET / "controls.json").read_bytes())["call_sites"]
        self.assertEqual([item[:2] for item in controls["shared"]["differences"]],
                         [["_rjem_sdallocx", 2], ["_rjem_sdallocx", 5]])
        separate = controls["separate"]
        self.assertEqual((separate["size"], separate["calls"], separate["rows"]), (8121, 170, 27))
        self.assertEqual(separate["matching"], 170)
        self.assertEqual(separate["differences"], [])

    def test_call_roles_and_actions(self):
        spec = importlib.util.spec_from_file_location("selector_sites", PACKET / "sites.py")
        sites = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sites)
        rows = self.target.frame(v.VA)["sites"]
        code = v.decode(self.target.body(v.VA, v.END - v.VA), v.VA)
        native = sites.classify(code, rows)
        self.assertEqual(len(native), 170)
        self.assertEqual({role for role, _ in native}, set(sites.ROLES))
        wrong = dict(native)
        wrong["hour", 99] = wrong.pop(("now", 1))
        with self.assertRaisesRegex(ValueError, "call families"):
            sites.compare(native, wrong)
        pc, route = native["thread5Inner", 1]
        self.assertEqual(route, native["pthread_detach", 1][1])
        self.assertTrue(route[0])
        for replacement in (None, (0, 0), (route[0], 1), (route[0] + 1, 0)):
            wrong = dict(native)
            wrong["thread5Inner", 1] = (pc, replacement)
            result = sites.compare(native, wrong)
            self.assertEqual(result["matching"], 169)
            self.assertEqual(result["differences"][0][:2], ["thread5Inner", 1])
        with self.assertRaisesRegex(ValueError, "ambiguous call coverage"):
            sites.classify(code, rows + rows)

    def test_spawn_specialization(self):
        checks = json.loads((PACKET / "controls.json").read_bytes())["thread"]
        direct, launch = checks["direct"], checks["launcher"]
        self.assertEqual(direct["reference_symbol"], launch["reference_symbol"])
        self.assertNotEqual(direct["called"], direct["reference_symbol"])
        self.assertEqual(launch["called"], launch["reference_symbol"])
        self.assertEqual((direct["called_size"], launch["called_size"]), (1797, 1894))
        prior = PACKET.parent / "RE-009-node115-abci-maintenance-thread"
        expected = (prior / "bodies.bin").read_bytes()[:1894]
        self.assertEqual(v.sha(expected), launch["called_sha256"])
        self.assertEqual(launch["called_relocations"], 43)
        ins = v.decode(self.target.body(v.VA + 0x1c4c, 5), v.VA + 0x1c4c)
        self.assertEqual((ins[0].mnemonic, ins[0].op_str), ("call", "0x2d46820"))

    def test_spawn_relocation(self):
        body, fields = self.functions[self.saved["compiler_symbol"]]
        pc, symbol = v.spawn_call(body, fields)
        for column, replacement in enumerate((pc, 2, 0)):
            bad = copy.deepcopy(fields)
            field, = [r for r in bad if r[3] == symbol]
            field[column] = replacement
            with self.assertRaisesRegex(ValueError, "spawn relocation"):
                v.spawn_call(body, bad)
        for i in range(pc, pc + 5):
            changed = bytearray(body)
            changed[i] ^= 1
            with self.assertRaises(ValueError):
                v.spawn_call(bytes(changed), fields)

    def test_registry(self):
        import byte_progress
        rows = [r for r in byte_progress.load_registry(ROOT)["windows"]
                if r["target"] == "node115" and r["start"] < v.END and v.VA < r["end"]]
        row, = rows
        self.assertEqual((row["start"], row["end"], row["component"]), (v.VA, v.END, "abci"))
        natural = json.loads((PACKET / "natural.json").read_bytes())
        self.assertEqual(row["comparison_mode"], "offset-aligned")
        self.assertFalse(row.get("relocations"))
        self.assertEqual(row["source"]["body_sha256"], natural["compiler"]["sha256"])
        self.assertEqual(row["source"]["length"], v.END - v.VA)
        self.assertEqual(row["target_body_sha256"], natural["target_sha256"])

    def test_natural_history(self):
        natural = json.loads((PACKET / "natural.json").read_bytes())
        model = natural["compiler"]
        self.assertEqual((model["size"], model["instructions"], model["calls"]), (8099, 1699, 170))
        self.assertEqual([g["near"] for g in model["iterators"]], [45, 46])
        self.assertTrue(all("6l1iter" in g["destination"] for g in model["iterators"]))
        control = json.loads((PACKET / "controls.json").read_bytes())["natural_short"]
        self.assertEqual(control["steps"], [44, 45])
        body = (PACKET / "nth_back.bin").read_bytes()
        raw = self.target.body(v.VA, v.END - v.VA)
        self.assertEqual(sum(a == b for a, b in zip(raw, body, strict=True)), 764)
        self.assertEqual(natural["raw_equal_bytes"], 764)
        self.assertEqual(v.sha(body), model["sha256"])

    def test_occupied_value_copies(self):
        body = (PACKET / "nth_back.bin").read_bytes()
        sites = v.copy_sites(v.decode(body, 0))
        self.assertEqual(len(sites["slots"]), 4)
        for pc in sites["copies"]:
            bad = bytearray(body)
            bad[pc:pc + 3] = bytes([0x90] * 3)
            with self.assertRaisesRegex(ValueError, "occupied value copies"):
                v.copy_sites(v.decode(bytes(bad), 0))

    def test_option_placement(self):
        body, fields = self.functions[self.saved["drop"]["symbol"]]
        prior = (v.WAVE / "placed.bin").read_bytes()[93304:93363]
        placed = v.place_drop(body, fields, prior)
        self.assertEqual(placed, (PACKET / "drop.bin").read_bytes())
        self.assertEqual(placed, self.target.body(v.DROP, 59))
        self.assertEqual(sum(x == y for x, y in zip(body, placed)), 51)
        self.assertEqual(sum(x == y for x, y in zip(prior, placed)), 55)
        self.assertEqual(placed[:53], prior[:53])
        self.assertEqual(placed[57:], prior[57:])
        for offset in (28, 53):
            self.assertEqual(v.DROP + offset + 4 + struct.unpack_from("<i", placed, offset)[0], 0x64DF4A0)
        for index in (0, 1):
            for column in range(4):
                changed = copy.deepcopy(fields)
                changed[index][column] = "wrong" if column == 3 else changed[index][column] + 1
                with self.subTest(index=index, column=column), self.assertRaisesRegex(ValueError, "relocations"):
                    v.place_drop(body, changed, prior)
        wrong = bytearray(prior)
        wrong[28] ^= 1
        with self.assertRaisesRegex(ValueError, "allocator slot"):
            v.place_drop(body, fields, wrong)

    def test_cleanup_paths(self):
        model, fields = self.functions[self.saved["compiler_symbol"]]
        for code, refs, key in ((model, fields, "compiler"), (self.target.body(v.VA, 8099), None, "target")):
            pairs = v.cleanup(code, refs)
            self.assertEqual(pairs, self.saved[key]["cleanup"])
            self.assertEqual(len(pairs), 5)
            for pair in pairs:
                self.assertEqual(pair["resume"] - pair["call"], 8)
                altered = bytearray(code)
                altered[pair["call"] - (v.VA if refs is None else 0) + 7] ^= 1
                with self.assertRaisesRegex(ValueError, "exception transfer"):
                    v.cleanup(bytes(altered), refs)
        control = json.loads((PACKET / "controls.json").read_bytes())["bare"]
        self.assertEqual((control["size"], control["instructions"], control["calls"]), (7982, 1673, 162))
        self.assertEqual(len(control["cleanup"]), 1)

    def test_cleanup_registration(self):
        import byte_progress
        row, = [r for r in byte_progress.load_registry(ROOT)["windows"]
                if r["target"] == "node115" and r["start"] == v.DROP]
        while row["evidence"] != str((PACKET / "records.json").relative_to(ROOT)):
            row = row["prior_candidate"]
        self.assertEqual(row["target_body_sha256"], self.saved["drop"]["placed_sha256"])
        self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])
        self.assertEqual(row["dependency"], "rust-core")
        self.assertEqual(row["prior_candidate"]["source"]["body_sha256"],
                         v.sha((v.WAVE / "placed.bin").read_bytes()[93304:93363]))
