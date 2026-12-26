"""ABCI unwind snapshot and source controls. The captured ELF is data only."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-abci-unwind-ledger"
spec = importlib.util.spec_from_file_location("abci_unwind_ledger", PACKET / "ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


class AbciUnwindLedger(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = ledger.uc.load_target()
        cls.rows = ledger.rows(PACKET / "ledger.tsv")
        cls.sources = ledger.rows(PACKET / "supplement.tsv")

    def test_snapshot_and_target(self):
        self.assertEqual(ledger.summary(self.rows), json.loads((PACKET / "summary.json").read_bytes()))
        starts = [int(r["start"], 16) for r in self.rows]
        self.assertEqual(starts, sorted(set(starts)))
        self.assertEqual(len(starts), 2392)
        for va, r in zip(starts, self.rows, strict=True):
            frame = self.target.frame(va)
            self.assertEqual(va + frame["range"], int(r["end"], 16))
            self.assertEqual(ledger.registry.frame_digest(frame), r["target_record"])
            self.assertEqual(ledger.registry.frame_sizes(frame), (int(r["fde_bytes"]), int(r["lsda_bytes"])))
            self.assertEqual(r["result"] == "open", r["evidence"] == "-")

    def test_replay_all_evidence(self):
        # Freeze membership only. A later registration or owner move must
        # not invalidate the historical list. ledger.py checks live membership.
        windows = {}
        for row in self.rows:
            va, end = int(row["start"], 16), int(row["end"], 16)
            windows[va] = dict(id=row["id"], end=end, target_body_sha256=hashlib.sha256(
                self.target.body(va, end - va)).hexdigest())
        live = ledger.reconcile(self.target, windows, self.sources)
        for old, new in zip(self.rows, live, strict=True):
            self.assertLessEqual(ledger.RANK[new["result"]], ledger.RANK[old["result"]], old["start"])
        self.assertEqual(len(self.sources), 66)
        self.assertEqual(len({row["start"] for row in self.sources}), 63)
        self.assertEqual({row["result"] for row in self.sources if row["start"] == "0x1f3d760"},
                         {"equal", "different"})

    def test_compiler_only(self):
        source = next(r for r in self.sources if r["field"] == "source_frame")
        with self.assertRaisesRegex(ValueError, "compiler frame path"):
            ledger.supplement(self.target, dict(source, field="target_frame"))
        with self.assertRaisesRegex(ValueError, "packet address"):
            ledger.supplement(self.target, dict(source, start="0x548ce30"))
        with self.assertRaisesRegex(ValueError, "duplicate supplemental"):
            ledger.reconcile(self.target, {}, [source, source])

    def test_new_objects_and_mutations(self):
        records = json.loads((PACKET / "frames.json").read_bytes())["records"]
        self.assertEqual(len(records), 21)
        padding = {0x41F9720, 0x36C6100, 0x24856A0, 0x450E130, 0x450E540, 0x450EB50,
                   0x57B9970, 0x22A00C0, 0x5ABA6E0}
        results = {r["start"]: r["result"] for r in self.rows}
        for r in records:
            want = self.target.frame(r["start"])
            have = r["compiled"]
            expected = "padding" if r["start"] in padding else "equal"
            self.assertEqual(ledger.classify(have, want), expected)
            # Preserve the original padding controls even after all nine have exact alternate builds.
            self.assertEqual(results[hex(r["start"])], "equal")
            with self.assertRaisesRegex(ValueError, "unlinked"):
                ledger.classify(dict(have, start=r["start"]), want)
            for change in (dict(range=have["range"] + 1), dict(cie="00"), dict(lsda="00"),
                           dict(personality="other"), dict(types=["other"])):
                self.assertEqual(ledger.classify(dict(have, **change), want), "different")

    def test_reused_code_checked_at_both_quorum_readers(self):
        records = json.loads((PACKET / "frames.json").read_bytes())["records"]
        pair = [r for r in records if r["start"] in (0x1E452A0, 0x1F6EAF0)]
        self.assertEqual(len(pair), 2)
        self.assertEqual(pair[0]["source_body_sha256"], pair[1]["source_body_sha256"])
        for record in pair:
            frame = self.target.frame(record["start"])
            self.assertEqual((frame["range"], len(frame["lsda"])), (5186, 253))
            self.assertEqual(ledger.classify(record["compiled"], frame), "equal")
            self.assertEqual(ledger.classify(dict(record["compiled"], lsda=None), frame), "different")

    def test_hst_placed_records_and_alignment(self):
        rows = json.loads((ledger.ITEMS / ledger.HST).read_bytes())["records"]
        self.assertEqual({r["start"] for r in rows}, {0x4000C30, 0x40FD150})
        for row in rows:
            ledger.check_placed(self.target, row)
            self.assertEqual(len(self.target.frame(row["start"])["lsda"]), 397)
            for field, offset in (("placed_cie", 0), ("placed_fde", 16), ("lsda", 0), ("lsda", 399)):
                changed = bytearray.fromhex(row["unwind"][field])
                changed[offset] ^= 1
                altered = dict(row["unwind"], **{field: changed.hex()})
                with self.assertRaises(ValueError):
                    ledger.check_placed(self.target, dict(row, unwind=altered))

    def test_binary_frame_sources(self):
        for item in self.sources:
            field = item["field"]
            if field not in ledger.BINARY_FIELDS:
                continue
            packet = ledger.ITEMS / item["packet"]
            row = json.loads(packet.read_bytes())["records"][int(item["index"])]
            self.assertEqual(ledger.check_binary_frame(self.target, row, field), "equal")
            key, _, name = field.partition("/")
            outer = row[key] if name or key == "unwind_and_location" else row
            fde = name or ("placed_fde" if key == "unwind_and_location" else key)
            cie = next(k for k in ("placed_cie", "source_cie", "object_cie", "cie") if k in outer)
            changes = [(fde, 8), (fde, -1), (cie, 0)]
            for table in ("lsda_hex", "lsda"):
                if table in outer and not outer[table].startswith("0x"):
                    changes.append((table, 0))
            for part, offset in changes:
                with self.subTest(start=item["start"], part=part, offset=offset):
                    data = bytearray.fromhex(outer[part])
                    data[offset] ^= 1
                    changed = {**outer, part: data.hex()}
                    altered = changed if outer is row else {**row, key: changed}
                    with self.assertRaises(ValueError):
                        ledger.check_binary_frame(self.target, altered, field)

    def test_shared_models_require_matching_code(self):
        for item in self.sources:
            if item["field"] != "models/unwind":
                continue
            packet = ledger.ITEMS / item["packet"]
            doc = json.loads(packet.read_bytes())
            row = doc["records"][int(item["index"])]
            frame = self.target.frame(row["start"])
            with self.assertRaisesRegex(ValueError, "missing or conflicting"):
                ledger.model_result(packet, doc, dict(row, source_body_sha256="0" * 64), frame)

    def test_copies_need_direct_independent_evidence(self):
        rows = ledger.rows(PACKET / "copies.tsv")
        self.assertEqual(len(rows), 16)
        origins = {r["origin"] for r in rows}
        self.assertEqual(len(origins), 14)
        self.assertTrue(origins.isdisjoint(r["start"] for r in rows))
        entries = ledger.copy_index()
        for row in rows:
            va, origin = int(row["start"], 16), int(row["origin"], 16)
            entry = entries[row["group"], va]
            anchor = {(origin, row["evidence"])}
            with self.assertRaisesRegex(ValueError, "independent"):
                ledger.check_copy(self.target, row, entry, set())
            with self.assertRaisesRegex(ValueError, "provenance"):
                ledger.check_copy(self.target, dict(row, origin=row["start"]), entry, anchor)
            with self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_copy(self.target, dict(row, body_sha256="0" * 64), entry, anchor)

    def test_same_code_does_not_establish_unwind_equality(self):
        row = ledger.rows(PACKET / "copies.tsv")[0]
        va, origin = int(row["start"], 16), int(row["origin"], 16)
        entry = ledger.copy_index()[row["group"], va]
        anchor = {(origin, row["evidence"])}
        ledger.check_copy(self.target, row, entry, anchor)
        fake = Mock(wraps=self.target)
        original, copy = self.target.frame(origin), self.target.frame(va)
        for field in ("cie", "cfa", "personality", "lsda", "types"):
            changed = {**copy, field: b"altered"}
            fake.frame.side_effect = lambda address: original if address == origin else changed
            with self.assertRaisesRegex(ValueError, "copy frame mismatch"):
                ledger.check_copy(fake, row, entry, anchor)

    def test_writer_frames_and_original_exchange_control(self):
        records = json.loads((PACKET / "writers.json").read_bytes())["records"]
        self.assertEqual(len(records), 14)
        exchange = set()
        for record in records:
            va = record["start"]
            frame = self.target.frame(va)
            self.assertEqual(ledger.writer_result(record["compiled"], frame), "equal")
            if "original" not in record:
                continue
            exchange.add(va)
            original = record["original"]
            self.assertEqual(ledger.writer_result(original, frame), "call-site-ranges")
            self.assertEqual(original["sites"][7], [2467, 10, 2485, 1])
            self.assertEqual(record["compiled"]["sites"][7], [2449, 28, 2485, 1])
            with self.assertRaisesRegex(ValueError, "compiler call sites"):
                ledger.writer_result(dict(original, sites=record["compiled"]["sites"]), frame)
        self.assertEqual(exchange, {0x269A1B0, 0x4E34320, 0x4E34CE0})

    def test_consolidated_compiler_frames(self):
        records = json.loads((PACKET / "waves.json").read_bytes())["records"]
        self.assertEqual(len(records), 12)
        self.assertEqual(sum(r["wave"] == 9 for r in records), 9)
        self.assertEqual(sum(r["wave"] == 5 for r in records), 3)
        selected = {hex(va): verdict for va, verdict, _ in ledger.wave_frames(self.target)}
        self.assertEqual(len(selected), 12)
        self.assertEqual(set(selected.values()), {"equal"})
        recorded = {r["start"]: r["result"] for r in self.rows}
        for address, verdict in selected.items():
            self.assertEqual(recorded[address], verdict)

    def test_consolidated_inputs_are_bound(self):
        records = json.loads((PACKET / "waves.json").read_bytes())["records"]
        for wave in (5, 9):
            row = next(r for r in records if r["wave"] == wave)
            folder = ledger.ITEMS / f"RE-001-node115-first-party-wave{wave}-consolidation"
            source = json.loads((folder / "census.json").read_bytes())
            original, = [r for r in source["records"] if r["start"] == row["start"]]
            blob = (folder / "bodies.bin").read_bytes()
            for key, value in (("packet", "wrong-probe"), ("end", row["end"] - 1),
                               ("source_body_sha256", "0" * 64), ("target_body_sha256", "0" * 64)):
                with self.subTest(wave=wave, key=key), self.assertRaises(ValueError):
                    ledger.check_wave(self.target, {**row, key: value}, original, blob)
            altered = bytearray(blob)
            altered[original["source_offset"]] ^= 1
            with self.assertRaisesRegex(ValueError, "wave compiler body"):
                ledger.check_wave(self.target, row, original, altered)
            bad = dict(row, compiled=dict(row["compiled"], cie="00"))
            self.assertEqual(ledger.check_wave(self.target, bad, original, blob), "different")

    def test_root_history_and_execution_frames(self):
        expected = {
            0x2BB37C0: "equal", 0x548D8C0: "equal", 0x548DAD0: "equal",
            0x5A03FA0: "equal", 0x5A046F0: "equal",
            0x150D9B0: "equal", 0x2A8DF90: "equal", 0x2C7CBA0: "equal",
            0x5942B40: "padding",
        }
        results = {va: status for va, status, _ in ledger.boundary_frames(self.target)}
        self.assertEqual(results, expected)
        recorded = {int(row["start"], 16): row["result"] for row in self.rows}
        # The original publication probe above remains a padding control.
        for va in results:
            self.assertEqual(recorded[va], "equal")
        publication, = [r for r in self.rows if r["start"] == "0x5942b40"]
        self.assertTrue(publication["evidence"].startswith("tail.json#"))

    def test_independent_target_checks_for_shared_code(self):
        records = json.loads((PACKET / "boundaries.json").read_bytes())["records"]
        root = [r for r in records if r["packet"].endswith("hash-batch-identity")]
        self.assertEqual(len(root), 3)
        self.assertEqual(len({r["source_body_sha256"] for r in root}), 1)
        self.assertEqual(len({r["target_body_sha256"] for r in root}), 3)
        for r in records:
            want = self.target.frame(r["start"])
            for field, value in (("range", want["range"] + 1), ("cie", "00")):
                with self.subTest(start=hex(r["start"]), field=field):
                    changed = dict(r["compiled"], **{field: value})
                    self.assertEqual(ledger.writer_result(changed, want), "different")

    def test_sequence_frame_verdicts(self):
        starts = {0x5649680, 0x483EA30, 0x483F2A0, 0x2200060, 0x2263480, 0x417A2C0, 0x2221CF0, 0x52971D0}
        expected = {va: "equal" for va in starts}
        expected[0x3D68D40] = "padding"
        results = {va: status for va, status, _ in ledger.reader_frames(self.target)}
        self.assertEqual(results, expected)
        self.assertEqual(len(self.target.frame(0x5649680)["lsda"]), 157)
        self.assertEqual(len(self.target.frame(0x417A2C0)["lsda"]), 153)
        recorded = {int(row["start"], 16): row["result"] for row in self.rows}
        self.assertEqual({va: recorded[va] for va in expected}, dict.fromkeys(expected, "equal"))
        visitor, = [r for r in self.rows if r["start"] == "0x3d68d40"]
        self.assertTrue(visitor["evidence"].startswith("tail.json#"))

    def test_sequence_sources_and_exception_tables(self):
        rows = json.loads((PACKET / "readers.json").read_bytes())["records"]
        self.assertEqual(len(rows), 9)
        for row in rows:
            va = row["start"]
            original, blob = ledger.reader_source(ledger.ITEMS / row["packet"], va)
            bad = bytearray(blob)
            bad[original["source_offset"]] ^= 1
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_slice(self.target, row, original, bad, row["end"] - va)
            original_frame = row["compiled"]
            self.assertIsNotNone(original_frame["lsda"])
            changed = dict(original_frame, lsda=None, sites=None)
            self.assertEqual(ledger.writer_result(changed, self.target.frame(va)), "different")

    def test_pending_objects(self):
        expected = {0x2357040: "padding", 0x5B7A830: "equal", 0x57D3EB0: "equal",
                    0x2759EB0: "equal", 0x37BB4F0: "equal"}
        actual = {va: result for va, result, _ in ledger.pending_frames(self.target)}
        self.assertEqual(actual, expected)
        rows = json.loads((PACKET / "pending.json").read_bytes())["records"]
        for row in rows:
            va = row["start"]
            source, blob = ledger.pending_source(va)
            altered = bytearray(blob)
            altered[source["source_offset"]] ^= 1
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_slice(self.target, row, source, altered, row["end"] - va)

    def test_history_and_set_padding(self):
        results = {va: verdict for va, verdict, _ in ledger.other_frames(self.target)}
        self.assertEqual(results, {0x2DBE650: "padding", 0x3CDBA10: "padding", 0x450E950: "padding"})

    def test_history_object_rejects_corruption_at_both_addresses(self):
        path = ledger.ITEMS / ledger.HISTORY
        original = json.loads((path / "matched.json").read_bytes())
        code = (path / "matched.bin").read_bytes()
        fields = original["unwind"]
        for va in (0x2DBE650, 0x3CDBA10):
            self.assertEqual(ledger.history_frame(self.target, va, original, code), "padding")
            for part, offset in (("cie", 19), ("fde", 8), ("fde", 17), ("fde", 23), ("fde", -1)):
                changed = bytearray.fromhex(fields[part]["source"])
                changed[offset] ^= 1
                updated = {**fields, part: dict(fields[part], source=changed.hex())}
                with self.subTest(va=hex(va), part=part, offset=offset), self.assertRaises(ValueError):
                    ledger.history_frame(self.target, va, dict(original, unwind=updated), code)
            table = bytearray.fromhex(fields["lsda_bytes"])
            table[-1] ^= 1
            changed = dict(fields, lsda_bytes=table.hex())
            with self.assertRaisesRegex(ValueError, "exception table"):
                ledger.history_frame(self.target, va, dict(original, unwind=changed), code)

    def test_repeated_order_and_entry_frames(self):
        doc = json.loads((PACKET / "orders.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.repeated_frames(self.target, doc)}
        self.assertEqual(results, dict.fromkeys(
            [0x420B9C0, 0x2754C70, 0x2D1D600, 0x5185200, 0x5185480], "equal"))
        for row in doc["records"]:
            with self.subTest(va=hex(row["start"])), self.assertRaisesRegex(ValueError, "target body"):
                digest = row["target_body_sha256"]
                row["target_body_sha256"] = "00" * 32
                try:
                    list(ledger.repeated_frames(self.target, doc))
                finally:
                    row["target_body_sha256"] = digest

    def test_repeated_frame_controls(self):
        doc = json.loads((PACKET / "orders.json").read_bytes())
        rows = doc["records"]
        for edited, message in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                                ([dict(rows[0], packet=ledger.ORDER_GATE)], "address")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.repeated_frames(self.target, dict(doc, records=edited)))
        for index in (1, 3, 4):
            row = rows[index]
            changed = dict(row, compiled=dict(row["compiled"], sites=[]))
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "inconsistent repeated"):
                list(ledger.repeated_frames(self.target, dict(doc, records=rows[:index] + [changed])))

    def test_thread_frames(self):
        doc = json.loads((PACKET / "threads.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.thread_frames(self.target, doc)}
        self.assertEqual(results, {0x2C7D950: "equal", 0x4D99190: "equal",
                                   0x2706500: "equal", 0x22ED710: "equal"})

    def test_thread_source_controls(self):
        doc = json.loads((PACKET / "threads.json").read_bytes())
        rows = doc["records"]
        for edited, message in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                                ([dict(rows[0], packet=rows[1]["packet"])], "packet")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.thread_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            for field, message in [("source_body_sha256", "compiler body"), ("target_body_sha256", "target body"),
                                   ("end", "extent")]:
                changed = dict(row, **{field: row["end"] + 1 if field == "end" else "00" * 32})
                with self.subTest(va=hex(row["start"]), field=field), self.assertRaisesRegex(ValueError, message):
                    list(ledger.thread_frames(self.target, dict(doc, records=[changed])))

    def test_reply_frames(self):
        doc = json.loads((PACKET / "replies.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.reply_frames(self.target, doc)}
        self.assertEqual(results, {0x5483230: "equal", 0x54835F0: "equal", 0x51AE110: "equal",
                                   0x3D29510: "equal", 0x3671C00: "equal", 0x3673480: "equal"})

    def test_reply_binding(self):
        doc = json.loads((PACKET / "replies.json").read_bytes())
        rows = doc["records"]
        for edited, message in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                                ([dict(rows[0], packet=rows[1]["packet"])], "address")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.reply_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            va = row["start"]
            source, blob = ledger.reply_source(va)
            altered = bytearray(blob)
            altered[source["source_offset"]] ^= 1
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_slice(self.target, row, source, altered, row["end"] - va)
            edited = dict(row, target_body_sha256="00" * 32)
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "target body"):
                list(ledger.reply_frames(self.target, dict(doc, records=[edited])))

    def test_reply_unwind_is_independent_of_body(self):
        doc = json.loads((PACKET / "replies.json").read_bytes())
        for row in doc["records"]:
            va = row["start"]
            source, blob = ledger.reply_source(va)
            frame = row["compiled"]
            changed = dict(row, compiled=dict(frame, cfa="ff" + frame["cfa"]))
            with self.subTest(va=hex(va)):
                self.assertEqual(ledger.check_slice(self.target, changed, source, blob, row["end"] - va),
                                 "different")

    def test_spot_frames(self):
        doc = json.loads((PACKET / "spot.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.spot_frames(self.target, doc)}
        self.assertEqual(results, {0x3BFED80: "equal", 0x4D78C10: "equal", 0x27596A0: "equal"})

    def test_spot_rejects_mixed_builds(self):
        doc = json.loads((PACKET / "spot.json").read_bytes())
        first, second, apart = doc["records"]
        for edited, message in [([first, second], "coverage"), ([first, first], "address"),
                                ([dict(first, variant="apart")], "variant"),
                                ([dict(apart, variant="named")], "variant"),
                                ([first, dict(second, compiled=apart["compiled"])], "spot build"),
                                ([dict(apart, source_body_sha256=first["source_body_sha256"])], "compiler body")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.spot_frames(self.target, dict(doc, records=edited)))

    def test_sequence_frames(self):
        doc = json.loads((PACKET / "sequences.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.sequence_frames(self.target, doc)}
        self.assertEqual(results, {0x41B97D0: "equal", 0x4147640: "equal"})

    def test_sequence_sources(self):
        doc = json.loads((PACKET / "sequences.json").read_bytes())
        pair, agent = doc["records"]
        for edited, message in [([pair], "coverage"), ([agent, agent], "address"),
                                ([dict(pair, packet="RE-001-node115-borrowed-pair-rmp")], "address"),
                                ([dict(agent, source_body_sha256=pair["source_body_sha256"])], "compiler body"),
                                ([dict(pair, target_body_sha256=agent["target_body_sha256"])], "target body")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.sequence_frames(self.target, dict(doc, records=edited)))

    def test_worker_frames(self):
        doc = json.loads((PACKET / "workers.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.worker_frames(self.target, doc)}
        self.assertEqual(results, {0x5484670: "equal", 0x36C5FA0: "equal", 0x5B1B250: "equal",
                                   0x36C5B50: "equal", 0x3D5DCA0: "padding", 0x4D98C40: "padding"})
        for row in doc["records"]:
            va = row["start"]
            if results[va] == "padding":
                cfa = bytes.fromhex(row["compiled"]["cfa"])
                self.assertEqual(cfa, self.target.frame(va)["cfa"] + bytes(4))
                changed = dict(row["compiled"], cfa=(cfa[:-1] + bytes([1])).hex())
                self.assertEqual(ledger.classify(changed, self.target.frame(va)), "different")

    def test_worker_inputs(self):
        doc = json.loads((PACKET / "workers.json").read_bytes())
        rows = doc["records"]
        for edited, message in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                                ([dict(rows[0], packet=rows[1]["packet"])], "address")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.worker_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            va = row["start"]
            source, blob = ledger.worker_source(va)
            altered = bytearray(blob)
            altered[source["source_offset"]] ^= 1
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_slice(self.target, row, source, altered, row["end"] - va)

    def test_quorum_worker_requires_unplaced_code(self):
        doc = json.loads((PACKET / "workers.json").read_bytes())
        row, = [r for r in doc["records"] if r["start"] == 0x5484670]
        source, blob = ledger.worker_source(row["start"])
        placed = (PACKET.parent / row["packet"] / "bodies.bin").read_bytes()
        self.assertNotEqual(blob, placed)
        with self.assertRaisesRegex(ValueError, "compiler body"):
            ledger.check_slice(self.target, row, source, placed, len(placed))

    def test_state_frames(self):
        doc = json.loads((PACKET / "state.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.state_frames(self.target, doc)}
        self.assertEqual(results, {0x22ED1F0: "equal", 0x3C12800: "equal",
                                   0x38D8100: "padding", 0x38D8240: "padding"})

    def test_state_provenance(self):
        doc = json.loads((PACKET / "state.json").read_bytes())
        rows = doc["records"]
        for edited, message in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                                ([dict(rows[0], packet=rows[1]["packet"])], "address")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.state_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            va = row["start"]
            source, blob = ledger.state_source(va)
            altered = bytearray(blob)
            altered[source["source_offset"]] ^= 1
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_slice(self.target, row, source, altered, row["end"] - va)

    def test_periodic_relocation_controls(self):
        doc = json.loads((PACKET / "state.json").read_bytes())
        for row in doc["records"]:
            if "fields" not in row:
                continue
            source, blob = ledger.state_source(row["start"])
            fields = source["relocations"]
            for bad in [dict(fields[0], offset=-1), dict(fields[0], offset=len(blob)-3),
                        dict(fields[0], width=8), dict(fields[0], kind=1), fields[1]]:
                with self.assertRaisesRegex(ValueError, "periodic relocation"):
                    ledger.unplaced_path(blob, [bad, *fields[1:]])
            for index in range(3):
                changed = [list(r) for r in row["fields"]]
                changed[0][index] += 1
                with self.assertRaisesRegex(ValueError, "periodic object relocations"):
                    list(ledger.state_frames(self.target, dict(doc, records=[dict(row, fields=changed)])))

    def test_quorum_line_records(self):
        doc = json.loads((PACKET / "lines.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.line_frames(self.target, doc)}
        self.assertEqual(results, {0x28B5950: "equal", 0x537D7B0: "equal"})
        first, second = doc["records"]
        self.assertEqual(first["compiled"], second["compiled"])
        self.assertNotEqual(first["target_body_sha256"], second["target_body_sha256"])
        conflict = dict(second, compiled=dict(second["compiled"], cfa="ff"))
        for edited, message in [([first], "coverage"), ([first, first], "address"),
                                ([first, conflict], "compiler frame"),
                                ([dict(first, target_body_sha256=second["target_body_sha256"])], "target body")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                list(ledger.line_frames(self.target, dict(doc, records=edited)))

    def test_digest_caller_frame(self):
        doc = json.loads((PACKET / "digest.json").read_bytes())
        self.assertEqual(ledger.digest_frame(self.target, doc), (0x457CF60, "padding", "digest.json#0"))
        row, = doc["records"]
        self.assertEqual(bytes.fromhex(row["compiled"]["cfa"]), self.target.frame(0x457CF60)["cfa"] + bytes(4))
        for change, message in [({"start": 0x452AAB0}, "address"), ({"end": row["end"] - 1}, "extent"),
                                ({"source_body_sha256": "00" * 32}, "compiler body")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                ledger.digest_frame(self.target, dict(doc, records=[dict(row, **change)]))

    def test_checkpoint_control_is_not_the_placement(self):
        record = json.loads((PACKET / "blocking.json").read_bytes())
        ledger.check_blocking(self.target, record)
        row, = [r for r in ledger.rows(PACKET / "ledger.tsv") if r["start"] == "0x452aab0"]
        self.assertEqual((row["result"], row["evidence"]), ("equal", "alignment.json#0"))
        self.assertEqual(record["frame"]["range"], 1053)
        self.assertEqual(self.target.frame(0x452AAB0)["range"], 1033)

    def test_checkpoint_relocation_controls(self):
        record = json.loads((PACKET / "blocking.json").read_bytes())
        for index in range(len(record["calls"])):
            calls = [list(call) for call in record["calls"]]
            calls[index][0] += 1
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "checkpoint relocation"):
                ledger.check_blocking(self.target, dict(record, calls=calls))
        with self.assertRaisesRegex(ValueError, "checkpoint call count"):
            ledger.check_blocking(self.target, dict(record, calls=record["calls"][:-1]))

    def test_checkpoint_frame_controls(self):
        record = json.loads((PACKET / "blocking.json").read_bytes())
        body = bytearray.fromhex(record["body"])
        body[0x3d0] ^= 1
        frame = record["frame"]
        for change, message in [({"body": body.hex()}, "compiler body"),
                                ({"target_body_sha256": "00" * 32}, "target body"),
                                ({"frame": dict(frame, range=1033)}, "extent"),
                                ({"frame": dict(frame, sites=frame["sites"][1:])}, "sites")]:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                ledger.check_blocking(self.target, dict(record, **change))

    def test_checkpoint_full_placement(self):
        data = json.loads((PACKET / "checkpoint.json").read_bytes())
        raw = (PACKET / "checkpoint.bin").read_bytes()
        placed = (PACKET / "placed.bin").read_bytes()
        self.assertEqual(len(raw), 1033)
        self.assertEqual(len(data["relocations"]), 46)
        self.assertEqual(sum(a == b for a, b in zip(raw, placed)), 854)
        self.assertEqual(ledger.checkpoint_frame(self.target, data, raw, placed),
                         (0x452AAB0, "padding", "checkpoint.json"))
        self.assertEqual(bytes.fromhex(data["compiled"]["cfa"]), self.target.frame(0x452AAB0)["cfa"] + bytes(4))
        self.assertEqual(placed, self.target.body(0x452AAB0, 1033))
        self.assertEqual(ledger.place_checkpoint(raw, data["relocations"]), placed)

    def test_checkpoint_bad_placements(self):
        data = json.loads((PACKET / "checkpoint.json").read_bytes())
        raw = (PACKET / "checkpoint.bin").read_bytes()
        fields = data["relocations"]
        for index in range(len(fields)):
            bad = list(fields)
            bad[index] = dict(bad[index], destination=bad[index]["destination"] + 1)
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "role bindings"):
                ledger.place_checkpoint(raw, bad)
        for at, msg in [(0x1c, "TLS load"), (0x1f, "unplaced field")]:
            altered = bytearray(raw)
            altered[at] ^= 1
            with self.assertRaisesRegex(ValueError, msg):
                ledger.place_checkpoint(altered, fields)
        with self.assertRaisesRegex(ValueError, "role bindings"):
            ledger.place_checkpoint(raw[:-1], fields)

    def test_checkpoint_candidate_preserves_history(self):
        candidate, = json.loads((PACKET / "candidate.json").read_bytes())["windows"]
        previous, = json.loads((ledger.STEP2 / "candidate.json").read_bytes())["windows"]
        self.assertEqual(candidate["prior_candidate"], previous)
        self.assertNotIn("comparison_mode", candidate)
        for key in ("id", "target", "component", "start", "end", "target_body_sha256"):
            self.assertEqual(candidate[key], previous[key])
        self.assertEqual(candidate["source"]["body_sha256"], candidate["target_body_sha256"])
        self.assertEqual(candidate["source"]["length"], 1033)
        self.assertEqual(candidate["source"]["path"], str((PACKET / "placed.bin").relative_to(ROOT)))

    def test_aligned_records(self):
        doc = json.loads((PACKET / "alignment.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.aligned_frames(self.target, doc)}
        self.assertEqual(results, dict.fromkeys((0x452AAB0, 0x457CF60, 0x38D8240, 0x38D8100), "equal"))
        for row in doc["records"]:
            va = row["start"]
            native = self.target.frame(va)
            placed = ledger.place_aligned(row, native)
            self.assertEqual(placed, self.target._record_bytes(native["fde"]))
            self.assertEqual(len(placed), len(bytes.fromhex(row["fde"])))
            self.assertEqual(placed[21:], bytes.fromhex(row["fde"])[21:])

    def test_layout_controls(self):
        doc = json.loads((PACKET / "alignment.json").read_bytes())
        records = doc["records"]
        for edited, message in [(records[:-1], "coverage"), (records + records[:1], "address")]:
            with self.assertRaisesRegex(ValueError, message):
                list(ledger.aligned_frames(self.target, dict(doc, records=edited)))
        for row in records:
            for index, reason in [(0, "header"), (4, "header"), (8, "header"), (12, "header"),
                                  (17, "program"), (-1, "program")]:
                data = bytearray.fromhex(row["fde"])
                data[index] ^= 1
                edited = dict(row, fde=data.hex())
                with self.subTest(va=hex(row["start"]), offset=index), self.assertRaisesRegex(ValueError, reason):
                    list(ledger.aligned_frames(self.target, dict(doc, records=[edited])))
            compiled = dict(row["compiled"], cfa=row["compiled"]["cfa"] + "00000000")
            with self.assertRaisesRegex(ValueError, "layout control"):
                list(ledger.aligned_frames(self.target, dict(doc, records=[dict(row, compiled=compiled)])))

    @staticmethod
    def placement_module():
        import sys
        from unittest.mock import patch
        spec = importlib.util.spec_from_file_location("abci_placement", PACKET / "placement.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"ledger": ledger}):
            spec.loader.exec_module(module)
        return module

    def test_unwind_data_placement(self):
        data = self.placement_module()
        spans = data.occupied()
        items = data.generate(self.target, self.rows, spans)
        counts = data.complete_coverage(self.target, self.rows, spans, items)
        self.assertEqual(counts, {data.FRAME: [2392, 120352], data.TABLE: [686, 32797],
                                  data.HEADER: [2392, 19136]})
        with self.assertRaisesRegex(ValueError, "uncovered"):
            data.complete_coverage(self.target, self.rows, spans, items[1:])
        with self.assertRaisesRegex(ValueError, "data overlap"):
            data.complete_coverage(self.target, self.rows, spans, items + items[:1])
        self.assertEqual((len(items), len({r[3] for r in items})), (188, 104))
        self.assertTrue(all(x[1] <= y[0] for x, y in zip(items, items[1:])))
        for section, count, total in [(data.FRAME, 72, 2864), (data.TABLE, 95, 5187), (data.HEADER, 21, 168)]:
            lengths = [len(r[-1]) for r in items if r[2] == section]
            self.assertEqual((len(lengths), sum(lengths)), (count, total))
        pointers = [r for r in items if r[2] == data.FRAME and len(r[-1]) == 4]
        self.assertEqual(len(pointers), 51)
        for address, _, _, va, _, value in pointers:
            frame = self.target.frame(va)
            self.assertEqual(address, frame["fde"] + 17)
            self.assertEqual(address + int.from_bytes(value, "little", signed=True), frame["lsda_va"])
        files = data.outputs(items)
        index = json.loads((ROOT / "research/data-windows.json").read_bytes())
        data.verify(files, index)
        with self.assertRaisesRegex(ValueError, "unwind shard count"):
            data.verify(files, dict(index, shards=index["shards"] + [data.SHARD]))
        with self.assertRaisesRegex(ValueError, "unwind pin"):
            data.verify(dict(files, **{data.BLOB: files[data.BLOB][1:]}), index)

    def test_registered_interval_subtraction(self):
        data = self.placement_module()
        spans = [(4, 10), (12, 15), (15, 20), (25, 30)]
        self.assertEqual(list(data.gaps(spans, 7, 20)), [(10, 12), (20, 25)])
        self.assertEqual(list(data.gaps(spans, 12, 8)), [])
        self.assertEqual(list(data.gaps(spans, 2, 2)), [(2, 4)])
        self.assertEqual(list(data.gaps(spans, 30, 1)), [(30, 31)])

    def test_hash_only_evidence_cannot_supply_data(self):
        data = self.placement_module()
        self.assertIsNone(data.compiler(0x275FE30, "RE-002-i11364-unwind-sweep-w1/results.tsv"))
        self.assertIsNone(data.compiler(0x415A7E0, "copies.tsv#0x415a7e0"))
        with self.assertRaisesRegex(ValueError, "local frame origin"):
            data.compiler(0x275FE30, "frames.json#0")

    def test_remaining_objects(self):
        doc = json.loads((PACKET / "remaining.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.final_frames(self.target, doc)}
        self.assertEqual(results, dict.fromkeys(
            [0x275FE30, 0x2760030, 0x27606D0, 0x2760BC0, 0x3D37A50, 0x4718810,
             0x3D66060, 0x45049C0, 0x415A7E0], "equal"))

    def test_remaining_controls(self):
        doc = json.loads((PACKET / "remaining.json").read_bytes())
        rows = doc["records"]
        first, second = rows[:2]
        conflict = dict(second, compiled=dict(second["compiled"], cfa="ff"))
        for edited, msg in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                            ([dict(first, variant="l1")], "variant"), ([first, conflict], "copy frame")]:
            with self.assertRaisesRegex(ValueError, msg):
                list(ledger.final_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            va = row["start"]
            source, blob = ledger.final_source(va)
            changed = bytearray(blob)
            changed[source["source_offset"]] ^= 1
            with self.subTest(va=hex(va)), self.assertRaisesRegex(ValueError, "compiler body"):
                ledger.check_slice(self.target, row, source, changed, row["end"] - va)

    def test_visitor_layouts(self):
        doc = json.loads((PACKET / "layouts.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.layout_frames(self.target, doc)}
        self.assertEqual(len(results), 18)
        self.assertEqual(set(results.values()), {"equal"})
        for variant, (_, starts) in ledger.LAYOUTS.items():
            with self.subTest(variant=variant):
                rows = [r for r in doc["records"] if r["variant"] == variant]
                self.assertEqual(tuple(r["start"] for r in rows), starts)
                self.assertEqual(len({r["source_body_sha256"] for r in rows}), 1)
                self.assertTrue(all(r["compiled"] == rows[0]["compiled"] for r in rows))

    def test_visitor_controls(self):
        doc = json.loads((PACKET / "layouts.json").read_bytes())
        rows = doc["records"]
        first, second = rows[:2]
        conflict = dict(second, compiled=dict(second["compiled"], cfa="ff"))
        for edited, msg in [(rows[:-1], "coverage"), (rows + rows[:1], "variant"),
                            ([dict(first, variant="replay")], "address"), ([first, conflict], "inconsistent")]:
            with self.assertRaisesRegex(ValueError, msg):
                list(ledger.layout_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            for field, message in [("source_body_sha256", "compiler body"), ("target_body_sha256", "target body")]:
                edited = dict(row, **{field: "00" * 32})
                with self.subTest(start=row["start"], field=field), self.assertRaisesRegex(ValueError, message):
                    list(ledger.layout_frames(self.target, dict(doc, records=[edited])))

    def test_all_registered_frames_have_exact_evidence(self):
        self.assertEqual(len(self.rows), 2392)
        self.assertEqual({r["result"] for r in self.rows}, {"equal"})
        self.assertTrue(all(r["evidence"] != "-" for r in self.rows))
        doc = json.loads((PACKET / "tail.json").read_bytes())
        results = {va: verdict for va, verdict, _ in ledger.tail_frames(self.target, doc)}
        self.assertEqual(len(results), 13)
        self.assertEqual(set(results.values()), {"equal"})

    def test_final_layout_controls(self):
        doc = json.loads((PACKET / "tail.json").read_bytes())
        rows = doc["records"]
        for edited, reason in [(rows[:-1], "coverage"), (rows + rows[:1], "address"),
                               ([dict(rows[0], packet="wrong")], "address")]:
            with self.assertRaisesRegex(ValueError, reason):
                list(ledger.tail_frames(self.target, dict(doc, records=edited)))
        for row in rows:
            frame = row["compiled"]
            padded = dict(frame, cfa=frame["cfa"] + "00000000")
            for change, message in [({"compiled": padded}, "frame difference"),
                                    ({"source_body_sha256": "00" * 32}, "compiler body"),
                                    ({"target_body_sha256": "00" * 32}, "target body")]:
                with self.subTest(va=hex(row["start"]), reason=message), self.assertRaisesRegex(ValueError, message):
                    edited = dict(row, **change)
                    list(ledger.tail_frames(self.target, dict(doc, records=[edited])))

    def test_history_layout_consistency(self):
        doc = json.loads((PACKET / "tail.json").read_bytes())
        first, second = [r for r in doc["records"] if r["start"] in (0x2DBE650, 0x3CDBA10)]
        self.assertEqual(first["compiled"], second["compiled"])
        changed = dict(second, compiled=dict(second["compiled"], cfa="00"))
        with self.assertRaisesRegex(ValueError, "tail copy conflict"):
            list(ledger.tail_frames(self.target, dict(doc, records=[first, changed])))
