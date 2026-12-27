"""Structural controls for the three #115 apply_block compilations."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-apply-block-pair-115"
spec = importlib.util.spec_from_file_location("apply_block_pair", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


collector_spec = importlib.util.spec_from_file_location("pair_collector", PACKET / "collector.py")
collector = importlib.util.module_from_spec(collector_spec)
collector_spec.loader.exec_module(collector)


worker_spec = importlib.util.spec_from_file_location("worker_probe", PACKET / "worker_probe.py")
worker = importlib.util.module_from_spec(worker_spec)
worker_spec.loader.exec_module(worker)


class ApplyBlockPair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.compiled = v.load()
        cls.doc = v.report(cls.target, cls.compiled)

    def test_recompute(self):
        self.assertEqual(self.doc, json.loads((PACKET / "records.json").read_bytes()))
        for key, size, n, count in (("compact", 6470, 21, 44), ("expanded", 6653, 25, 56), ("catchup", 8551, 31, 82)):
            rec = self.doc["layouts"][key]
            self.assertEqual(rec["compiler"]["size"], size)
            for side in ("target", "compiler"):
                row = rec[side]
                self.assertEqual(len(row["calls"]), n)
                self.assertEqual(sum(map(len, row["edges"].values())), count)
                if key == "catchup":
                    self.assertEqual(row["edges"]["save_catchup"], [])
                    self.assertIn("save_catchup", row["edges"]["query_catchup"])
                    self.assertEqual(row["edges"]["prune_digest"], ["select_catchup"])
                    continue
                self.assertEqual(row["edges"]["save_bad"], [])
                self.assertEqual(row["edges"]["zip_results"], ["after_actions", "insert"])
                self.assertIn("save_bad", row["edges"]["binary_search"])
                self.assertEqual(row["edges"]["split_digest"], ["post"])

    def test_nonoverlapping_results(self):
        for row in self.doc["layouts"].values():
            for side in ("target", "compiler"):
                stores = row[side]["stores"]
                self.assertEqual(len(stores), 18)
                self.assertEqual(stores[-1][1:], [248, 1])
                self.assertEqual(sorted(i for _, a, n in stores for i in range(a, a + n)), list(range(249)))

    def test_wrong_layout(self):
        for key, (body, fields, pad) in self.compiled.items():
            other = "expanded" if key == "compact" else "compact"
            with self.assertRaisesRegex(ValueError, "call roles"):
                v.project(body, other, pad, fields)

    def test_changed_edge_without_call_count_change(self):
        rec = self.doc["layouts"]["compact"]
        model = copy.deepcopy(rec["compiler"])
        model["edges"]["split_raw"].remove("split_digest")
        with self.assertRaisesRegex(ValueError, "adjacency"):
            v.equal_edges(rec["target"], model)

    def test_overwritten_result_byte(self):
        for key, (body, fields, pad) in self.compiled.items():
            pc = self.doc["layouts"][key]["compiler"]["stores"][-1][0]
            bad = bytearray(body)
            self.assertEqual(bad[pc + 2], 248)
            bad[pc + 2] = 247
            with self.assertRaisesRegex(ValueError, "result stores"):
                v.project(bytes(bad), key, pad, fields)

    def test_hoisted_pointer(self):
        for key, (body, fields, pad) in self.compiled.items():
            if key == "catchup":
                continue
            for symbol in ("release_element", "binary_search", "record"):
                altered = copy.deepcopy(fields)
                field, = [r for r in altered if r[3] == symbol]
                field[2] = 0
                with self.assertRaisesRegex(ValueError, "load field"):
                    v.project(body, key, pad, altered)

    def test_exchanged_calls(self):
        for key, (body, fields, pad) in self.compiled.items():
            altered = copy.deepcopy(fields)
            a, = [r for r in altered if r[3] == ("prune_raw" if key == "catchup" else "split_raw")]
            b, = [r for r in altered if r[3] == ("prune_digest" if key == "catchup" else "split_digest")]
            a[3], b[3] = b[3], a[3]
            changed = v.project(body, key, pad, altered)
            with self.assertRaisesRegex(ValueError, "adjacency"):
                v.equal_edges(self.doc["layouts"][key]["target"], changed)

    def test_changed_target_call(self):
        for key, (va, n, _) in v.LAYOUTS.items():
            rec = self.doc["layouts"][key]["target"]
            body = bytearray(self.target.body(va, n))
            body[rec["calls"]["start_catchup" if key == "catchup" else "begin"] + 1] ^= 1
            with self.assertRaisesRegex(ValueError, "call roles"):
                v.project(bytes(body), key, rec["first_pad"])

    def test_timing_stage(self):
        body, fields, pad = self.compiled["expanded"]
        for stage, pc in enumerate(self.doc["layouts"]["expanded"]["compiler"]["timing"], 1):
            bad = bytearray(body)
            self.assertEqual(bad[pc-4], stage)
            bad[pc-4] = 0
            with self.assertRaisesRegex(ValueError, "timing arguments"):
                v.project(bytes(bad), "expanded", pad, fields)

    def test_queue_and_writer(self):
        for side in ("target", "compiler"):
            edges = self.doc["layouts"]["catchup"][side]["edges"]
            self.assertEqual(edges["start_catchup"], ["pending"])
            self.assertEqual(edges["pending"], ["receipts"])
            self.assertEqual(edges["receipts"], ["apply_catchup"])
            self.assertEqual(edges["create_writer"], ["release_writer"])
            self.assertEqual(edges["release_writer"], ["write_digest"])
            self.assertEqual(edges["lazy"], ["flush"])
            self.assertIn("promote", edges["action_search"])
            self.assertIn("tree_insert", edges["promote"])

    def test_catchup_operands(self):
        for side in ("target", "compiler"):
            info = self.doc["layouts"]["catchup"][side]
            sites = info["catchup"]
            lo, hi = sites["thresholds"]
            body, fields, pad = self.compiled["catchup"]
            if side == "target":
                va, n, _ = v.LAYOUTS["catchup"]
                body, fields, pad = self.target.body(va, n), None, info["first_pad"]
            for pc, value, message in [(sites["queue"], 0x40c0, "pending queue"),
                                       (sites["stride"], 328, "pending stride"),
                                       (lo, 32, "map threshold"), (hi, 64, "map threshold"),
                                       (sites["gate"], 0x32a, "flush gate")]:
                bad = bytearray(body)
                needle = value.to_bytes(4 if value > 255 else 1, "little")
                at = bad.index(needle, pc + 2, pc + 12)
                bad[at] ^= 1
                with self.assertRaisesRegex(ValueError, message):
                    v.project(bytes(bad), "catchup", pad, fields)

    def test_stored_clock(self):
        body, fields, pad = self.compiled["catchup"]
        calls = self.doc["layouts"]["catchup"]["compiler"]["calls"]
        for disp in (0x60, 0x68):
            bad = bytearray(body)
            pc = bad.index(bytes([disp]), calls["start_catchup"] + 6, calls["pending"])
            bad[pc] ^= 1
            with self.assertRaisesRegex(ValueError, "stored clock"):
                v.project(bytes(bad), "catchup", pad, fields)

    def test_typed_helper_calls(self):
        typed = json.loads((PACKET / "typed.json").read_bytes())
        roles = {helper["symbol"]: key for key, helper in typed["helpers"].items()}
        self.assertEqual(len(roles), 4)
        for name, count in (("compact", 46), ("expanded", 58)):
            va, size, _ = v.LAYOUTS[name]
            pad = self.doc["layouts"][name]["target"]["first_pad"]
            actual = v.project(self.target.body(va, size), name, pad, local=roles)
            saved = typed["callers"][name]
            self.assertEqual(saved["target"], actual["calls"])
            self.assertEqual(saved["edges"], actual["edges"])
            self.assertEqual(sum(map(len, saved["edges"].values())), count)
            self.assertEqual(saved["edges"]["payload_drop"], ["apply_actions"])
            self.assertEqual(saved["edges"]["merged_drop"], ["after_actions"])
            for role, helper in typed["helpers"].items():
                pc = va + actual["calls"][role]
                call = self.target.body(pc, 5)
                self.assertEqual(call[0], 0xe8)
                self.assertEqual(pc + 5 + int.from_bytes(call[1:], "little", signed=True), helper["va"])

    def test_typed_helper_references(self):
        typed = json.loads((PACKET / "typed.json").read_bytes())
        for library, records in (("RE-001-node115-foundation-zip", "records.json"),
                                 ("RE-009-node115-abci-outcome-map-conversions", "compiled.json")):
            prior = json.loads((PACKET.parent / library / records).read_bytes())["records"]
            entries = {r["start"]: r for r in prior}
            checked = 0
            for helper in typed["helpers"].values():
                if helper["va"] not in entries:
                    continue
                r = entries[helper["va"]]
                self.assertEqual(r["source_body_sha256"], helper["sha256"])
                self.assertEqual(r["end"] - r["start"], helper["size"])
                self.assertEqual([[f["offset"], f["kind"], f["addend"]] for f in r["relocations"]],
                                 helper["fields"])
                checked += 1
            self.assertEqual(checked, 2)

    def test_typed_wrong_cleanup(self):
        typed = json.loads((PACKET / "typed.json").read_bytes())
        roles = {helper["symbol"]: key for key, helper in typed["helpers"].items()}
        for name in ("compact", "expanded"):
            va, size, _ = v.LAYOUTS[name]
            pad = self.doc["layouts"][name]["target"]["first_pad"]
            body = bytearray(self.target.body(va, size))
            pc = typed["callers"][name]["target"]["payload_drop"]
            other = typed["helpers"]["merged_drop"]["va"]
            body[pc+1:pc+5] = (other - va - pc - 5).to_bytes(4, "little", signed=True)
            with self.assertRaisesRegex(ValueError, "call roles"):
                v.project(bytes(body), name, pad, local=roles)
        va, size, _ = v.LAYOUTS["catchup"]
        with self.assertRaisesRegex(ValueError, "typed layout"):
            v.project(self.target.body(va, size), "catchup", 0, local=roles)

    def test_join_failure_paths(self):
        paths = json.loads((PACKET / "typed.json").read_bytes())["failure_paths"]
        for key, starts in (("catchup", [0x26a1e90, 0x26a8ab0, 0x230f410]),
                            ("live", [0x4e44ef0, 0x4e4df10, 0x5b4e6c0, 0x5b232a0])):
            path = paths[key]
            self.assertEqual([h["start"] for h in path["helpers"]], starts)
            for layout, offsets in path["callers"].items():
                pc = v.LAYOUTS[layout][0] + offsets["target"]
                call = self.target.body(pc, 5)
                self.assertEqual(call[0], 0xe8)
                self.assertEqual(pc + 5 + int.from_bytes(call[1:], "little", signed=True), starts[0])
            for h, dest in zip(path["helpers"][:-1], starts[1:], strict=True):
                pc = h["start"] + h["call"]
                call = self.target.body(pc, 5)
                self.assertEqual(call[0], 0xe8)
                self.assertEqual(pc + 5 + int.from_bytes(call[1:], "little", signed=True), dest)
                self.assertIn([h["call"] + 1, 4, -4], h["fields"])

    def test_join_exception_tables(self):
        paths = json.loads((PACKET / "typed.json").read_bytes())["failure_paths"]
        for label, path in paths.items():
            start = path["helpers"][0]["start"]
            rows = self.target.frame(start)["sites"]
            self.assertEqual([list(r) for r in rows], path["sites"])
            self.assertIn((0x90, 25, 0xab, 0), rows)
            nested = [r for r in rows if r[0] <= 0xb5 < r[0] + r[1]]
            self.assertEqual(len(nested), 1)
            self.assertEqual(nested[0][2:], (0xda, 1) if label == "live" else (0, 0))

    def collector_cases(self):
        data = json.loads((PACKET / "typed.json").read_bytes())["collectors"]
        for label, info in data.items():
            raw = self.target.body(info["start"], info["end"] - info["start"])
            obj = (PACKET / (label + "_collector.bin")).read_bytes()
            self.assertEqual(v.digest(raw), info["target_sha256"])
            self.assertEqual(v.digest(obj), info["source_sha256"])
            self.assertNotEqual(len(raw), len(obj))
            yield raw, info["target"]
            yield obj, info["compiler"]

    def test_collector_stores(self):
        for body, record in self.collector_cases():
            self.assertEqual(collector.trace(body), record)
            self.assertEqual(sorted((offset, width) for _, offset, width in record["stores"]),
                             [(0, 16), (16, 16), (32, 8), (40, 8), (48, 16)])

    def test_collector_scale(self):
        for body, record in self.collector_cases():
            bad = bytearray(body)
            pc = record["scale"]
            self.assertEqual(bad[pc+3], 6)
            bad[pc+3] = 5
            with self.assertRaisesRegex(ValueError, "allocation scale"):
                collector.trace(bytes(bad))

    def test_collector_store_sources(self):
        for body, record in self.collector_cases():
            # Exchange the two vector register operands while preserving store coverage.
            vector = [pc for pc, off, _ in record["stores"] if off in (0, 16)]
            bad = bytearray(body)
            for pc in vector:
                self.assertEqual(bad[pc:pc+2], bytes([15, 17]))
                bad[pc+2] ^= 8
            with self.assertRaisesRegex(ValueError, "row origins"):
                collector.trace(bytes(bad))

    def test_collector_window_bounds(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        for entry in json.loads((PACKET / "typed.json").read_bytes())["collectors"].values():
            row, = [w for w in windows if w["target"] == "node115"
                    and w["start"] < entry["end"] and w["end"] > entry["start"]]
            self.assertEqual((row["dependency"], row["comparison_mode"]), ("rust-alloc", "extent-mismatch"))
            self.assertEqual(row["source"]["body_sha256"], entry["source_sha256"])
            self.assertNotIn("relocations", row)

    def test_worker_handoff(self):
        data = json.loads((PACKET / "worker.json").read_bytes())
        caller = self.target.body(worker.CALLER, 8204)
        code = self.target.body(worker.START, 2125)
        self.assertEqual(worker.inspect(caller, code, True), data["native"])
        self.assertEqual(data["target_sha256"], v.digest(code))
        self.assertEqual(data["model"]["size"], len(code))
        self.assertEqual(data["equal_positions"], 356)
        self.assertNotEqual(data["model"]["instructions"], data["native"]["instructions"])
        self.assertEqual(len(data["bindings"]), 42)
        instructions = worker.decode(code)
        for pc, dest, *_ in data["bindings"]:
            inst = instructions[pc]
            self.assertEqual(worker.START + pc + inst.size + int.from_bytes(inst.bytes[-4:], "little", signed=True),
                             dest)

    def test_worker_rejects_wrong_call_and_stores(self):
        caller = self.target.body(worker.CALLER, 8204)
        code = self.target.body(worker.START, 2125)
        for pc, label in ((0xcee, "worker destination"), (0x193c, "return origin")):
            bad = bytearray(caller)
            bad[pc] ^= 1
            with self.assertRaisesRegex(ValueError, label):
                worker.inspect(bytes(bad), code, True)
        for pc, label in ((0x679, "capacity guard"), (0x699, "return origin")):
            bad = bytearray(code)
            bad[pc] ^= 1
            with self.assertRaisesRegex(ValueError, label):
                worker.inspect(caller, bytes(bad), True)

    def test_registry(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        for name, rec in self.doc["layouts"].items():
            row, = [w for w in windows if w["target"] == "node115"
                    and w["start"] < rec["end"] and w["end"] > rec["start"]]
            if name in ("compact", "expanded"):
                # The current compiler objects supersede only these two layouts.
                self.assertEqual(row["target_body_sha256"], rec["target"]["sha256"])
                self.assertEqual((row["start"], row["end"]), (rec["start"], rec["end"]))
                self.assertEqual(row["source"]["length"], rec["end"] - rec["start"])
                self.assertNotEqual(row.get("comparison_mode"), "extent-mismatch")
                # The first prior candidate is the unplaced full-length build.
                self.assertEqual(row["prior_candidate"]["evidence"],
                                 "research/work-items/RE-009-node115-apply-block/records.json")
                self.assertEqual(row["target_body_sha256"], rec["target"]["sha256"])
                self.assertTrue(row["prior_candidate"]["relocations"])
                self.assertEqual(row["prior_candidate"]["source"]["length"], rec["end"] - rec["start"])
                row = row["prior_candidate"]["prior_candidate"]
            self.assertEqual(row["comparison_mode"], "extent-mismatch")
            self.assertEqual(row["source"]["length"], rec["compiler"]["size"])
            self.assertEqual(row["source"]["body_sha256"], rec["compiler"]["sha256"])
            self.assertEqual(row["target_body_sha256"], rec["target"]["sha256"])
            self.assertNotIn("relocations", row)
