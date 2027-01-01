"""#3920 / #11364. Node #115 DEX constructor bindings and the seven compiled frames."""
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SWEEP = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-dex-registry-3920"
spec = importlib.util.spec_from_file_location("dex_unwind_3920", SWEEP / "verify.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
place = sweep.load("dex_place_3920", sweep.PLACEMENT / "verify.py")
sys.path.insert(0, str(ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class DexRecovery(unittest.TestCase):
    def test_packet_coverage(self):
        for packet in (SWEEP, sweep.PLACEMENT):
            entries = parse_manifest(packet / "MANIFEST.sha256")
            paths = {str(p.relative_to(packet)) for p in sorted(packet.rglob("*"))
                     if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts}
            self.assertEqual({name for _, name in entries}, paths)
            for want, name in entries:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), want, name)

    def test_two_reads_of_one_constant_and_exact_fields(self):
        res = place.verify()
        body = (sweep.PLACEMENT / "placed.bin").read_bytes()
        raw = sweep.original("create")
        by_offset = {r["offset"]: r for r in res["bindings"]}
        self.assertEqual(len(by_offset), 37)
        self.assertEqual(res["unplaced_raw_equal"], 2537)
        self.assertEqual(len(raw), len(body))
        self.assertEqual(len(body), 2681)
        self.assertEqual(by_offset[0x50E]["symbol_index"], by_offset[0x519]["symbol_index"])
        self.assertEqual(by_offset[0x50E]["symbol_base"], "0x7d22c3")
        self.assertEqual(by_offset[0x50E]["target"], "0x7d22d1")
        self.assertEqual(by_offset[0x519]["target"], "0x7d22c3")
        self.assertEqual(by_offset[0xA75]["jump_slot"], "0x64ee178")
        fixed = set(range(len(raw))) - {at + i for at in by_offset for i in range(4)}
        self.assertEqual(len(fixed), 2533)
        self.assertTrue(all(raw[i] == body[i] for i in fixed))
        self.assertEqual(place.digest(body), place.probe.EXPECTED_TARGET_BODY_SHA256)
        shard = place.bp.loads_evidence((ROOT / place.SHARD).read_bytes())
        row, = shard["windows"]
        while row["source"]["path"] != str((sweep.PLACEMENT / "placed.bin").relative_to(ROOT)):
            row = row["prior_candidate"]
        self.assertIsNone(row["relocations"])
        self.assertEqual(row["source"]["body_sha256"], res["placed_sha256"])
        self.assertEqual(row["unwind"], res["unwind"])
        prior = row["prior_candidate"]
        self.assertEqual(prior["source"]["body_sha256"], place.OBJECT_BODY)
        self.assertEqual(prior["relocations"]["pointer"], ["records", 0, "relocations"])
        for name in ("id", "target", "component", "start", "end", "target_body_sha256"):
            self.assertEqual(row[name], prior[name])

    def test_destination_and_compiler_annotations_are_checked(self):
        rec, = place.bp.loads_evidence((place.SOURCE / "records.json").read_bytes())["records"]
        obj = place.bp.loads_evidence((place.HERE / "records.json").read_bytes())["object"]
        source = sweep.original("create")
        view = place.probe.Node115View(place.probe.authenticate_target(place.probe.resolve_target_path()))
        rels = rec["relocations"]
        for key in ("symbol", "target", "got_slot", "registered_window", "role"):
            bad = [{**rels[0], key: "other"}, *rels[1:]]
            with self.subTest(key=key), self.assertRaises(ValueError):
                place.place(view, source, {**rec, "relocations": bad}, obj)
        with self.assertRaisesRegex(ValueError, "layout"):
            place.place(view, source, rec, obj, {**place.LAYOUT, "jemalloc_malloc": 0x64DF4A0})

    def test_compiled_frames_and_ledger_import(self):
        with contextlib.redirect_stdout(io.StringIO()):
            rows, count = sweep.verify(controls=True)
        self.assertEqual(count, 887)
        self.assertEqual(len(rows), 7)
        self.assertEqual(sum(row[2] for row in rows), 7083)
        image = sweep.uc.load_target()
        # Read this ledger in isolation so that no earlier, better or duplicate
        # record can hide a missing row or an unrecognised packet path.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            file = root / SWEEP.relative_to(ROOT) / "results.tsv"
            file.parent.mkdir(parents=True)
            file.write_bytes((SWEEP / "results.tsv").read_bytes())
            got = sweep.ur.import_ledgers(image, root)
        self.assertEqual(set(got), {0x22B2120, 0x22B2750, 0x25D5950, 0x4469DE0,
                                    0x50BB630, 0x5ACA0F0, 0x5ACAB10})
        for start, _, _, _, _, digest in rows:
            self.assertEqual((got[start]["result"], got[start]["record"]), ("equal", digest))


if __name__ == "__main__":
    unittest.main()
