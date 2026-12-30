"""Verification and negative controls for RE-004-i3908-assets-relocations (Issue #3908)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-assets-relocations"

sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from replaced_rows import MOVED, earlier_registry  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("assets_i3908_reloc_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class AssetsI3908RelocationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-assets-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_stale_witness_relocation_bounds(self) -> None:
        fits = self.mod._relocations_fit_window
        self.assertTrue(fits([{"offset": 0}, {"offset": 110}], 114))
        self.assertFalse(fits([{"offset": 210}], 114), "a field beyond the window must be excluded")
        self.assertFalse(fits([{"offset": 111}], 114), "a truncated four-byte field must be excluded")
        self.assertFalse(fits([{"offset": -4}], 114), "a negative field must be excluded")
        self.assertFalse(fits([{"offset": True}], 114), "JSON booleans are not field offsets")

    def test_stale_relocation_pointer_chains(self) -> None:
        rows = [[{"offset": 21}, {"offset": 34}] for _ in range(4)]
        document = {"records": [{"relocations": row} for row in rows]}

        def load_json_ev(path):
            self.assertEqual(path, "synthetic.json")
            return document

        def resolve(pointer):
            ref = {"path": "synthetic.json", "pointer": pointer}
            return self.mod._load_relocation_rows(ref, load_json_ev)

        self.assertEqual(resolve(["records", 0, "relocations"]), rows[0])
        self.assertEqual(resolve(["records", 3, "relocations", 1]), [rows[3][1]])

        # The four stale RE-010 paths observed on main 7f27ca4a76d5.
        observed = (
            (0x28926D0, 0, 1057),
            (0x2893090, 1, 1059),
            (0x3BE3A60, 2, 1607),
            (0x3BE3F10, 3, 1608),
        )
        for start, record, index in observed:
            with self.subTest(start=hex(start), record=record, index=index):
                self.assertEqual(resolve(["records", record, "relocations", index]), [])

        invalid_pointers = (
            ["records", 0, "relocations", -1],
            ["records", 4, "relocations"],
            ["records", True, "relocations"],
            ["records", "0", "relocations"],
            ["records", 0, "missing"],
            ["records", 0, "relocations", 0, "offset", "child"],
            ("records", 0, "relocations"),
            None,
        )
        for pointer in invalid_pointers:
            with self.subTest(pointer=pointer):
                self.assertEqual(resolve(pointer), [])

    def test_stale_copy_fields_inside_wrong_fde(self) -> None:
        # The four fields of differing.json record 502 at 2d8eb678 fit
        # 0x4da94e0, but its only call displacement is at +220. Recreate
        # the swap independently of future table indices and registrations.
        def window(start, size):
            off = self.text["offset"] + start - self.text["address"]
            body = self.target[off : off + size]
            return {"start": start, "end": start + size, "target_body_sha256": bp.digest(body)}, body

        wrong, body = window(0x4DA94E0, 233)
        owner, _ = window(0x41D27B0, 316)
        self.assertEqual(body[219:224], bytes.fromhex("e8e0745000"))
        self.assertEqual(wrong["start"] + 224 + struct.unpack_from("<i", body, 220)[0], 0x52B0AA0)
        rows = [{"offset": i} for i in (70, 141, 180, 214)]
        self.assertTrue(self.mod._relocations_fit_window(rows, len(body)))
        source = {"body_sha256": "a8d798f8e09a166c12da444168f75578dc350c38cd5d9c95c3d7f10749a59008"}
        record = {**owner, "source": source, "source_body_sha256": source["body_sha256"], "relocations": rows}
        for name in ("strict", "differing"):
            path = f"research/work-items/RE-001-node115-exact-copy-registration/{name}.json"
            ref = {"path": path, "pointer": ["records", 0, "relocations"]}
            candidate = {"relocations": ref, "source": source}

            def matches(w, row=record):
                return self.mod._witness_matches(w, candidate, rows, lambda key: {path: {"records": [row]}}[key])

            self.assertTrue(matches(owner))
            self.assertFalse(matches(wrong))
            self.assertFalse(matches(owner, {**record, "relocations": rows[1:]}))
            self.assertFalse(matches({**owner, "start": owner["start"] + 1}))
            self.assertFalse(matches({**owner, "end": owner["end"] - 1}))
            self.assertFalse(matches({**owner, "target_body_sha256": wrong["target_body_sha256"]}))
            self.assertFalse(matches(owner, {**record, "source": {"body_sha256": "0" * 64}}))
            self.assertFalse(matches(owner, {**record, "source_body_sha256": "0" * 64}))

        # The alternative action table stores its source offset directly.
        ref = {"path": self.mod.ALT_TABLE, "pointer": ["records", 0, "relocations"]}
        candidate = {"relocations": ref, "source": {**source, "offset": 17}}
        alt = {**owner, "relocations": rows, "source_body_sha256": source["body_sha256"], "source_offset": 17}

        def load(_):
            return {"records": [alt]}

        self.assertTrue(self.mod._witness_matches(owner, candidate, rows, load))
        self.assertFalse(self.mod._witness_matches(wrong, candidate, rows, load))
        alt["source_offset"] += 1
        self.assertFalse(self.mod._witness_matches(owner, candidate, rows, load))

    def test_deterministic_rebuild_and_counts(self) -> None:
        with earlier_registry(ROOT, PACKET.name) as registry:
            placed, rejected, comp, _delta = self.mod.run_placement(ROOT, registry)
        self.assertEqual(placed, self.placed)
        self.assertEqual(rejected, self.rejected)
        # One census window that this packet did not change now belongs to info-api.
        with MOVED.open() as table:
            self.assertIn("0x2f18e80\tnode115-fp-ser3-assets-2f18e80\tassets\t\tinfo-api\t\t\n", table)
        total = self.comp["summary"]["total_pre_swarm_assets_windows"]
        self.assertEqual(comp["summary"], {**self.comp["summary"], "total_pre_swarm_assets_windows": total - 1})
        self.assertEqual(comp["witness_bindings"], self.comp["witness_bindings"])
        self.assertEqual(comp["records"], self.comp["records"])
        s = self.comp["summary"]
        self.assertEqual(s["upgraded_windows"], 140)
        self.assertEqual(s["upgraded_bytes"], 24750)
        self.assertEqual(s["full_raw_equal_windows"], 108)
        self.assertEqual(s["full_raw_equal_bytes"], 16596)
        self.assertEqual(s["accepted_relocations"], 328)
        self.assertEqual(s["rejected_relocations"], 7)
        self.assertEqual(s["raw_equal_byte_gain"], 1283)

    def test_reversibility_shift_and_corruption_controls(self) -> None:
        for rec in self.comp["records"]:
            s, e = rec["start"], rec["end"]
            n = e - s
            off0 = rec["source_offset"]
            pbytes = self.placed[off0 : off0 + n]
            self.assertEqual(bp.digest(pbytes), rec["source_body_sha256"])

            t_off = self.text["offset"] + (s - self.text["address"])
            tbytes = self.target[t_off : t_off + n]
            self.assertEqual(bp.digest(tbytes), rec["target_body_sha256"])

            # Verify placed body under surviving relocations
            res = bp.compare(pbytes, tbytes, rec["relocations"])
            self.assertTrue(res["relocation_qualified"], rec["id"])
            if rec["raw_equal"]:
                self.assertEqual(rec["relocations"], [])
                self.assertTrue(res["raw_equal"], rec["id"])
                self.assertEqual(pbytes, tbytes, rec["id"])

            # Verify honest rejected trial bytes fail target comparison if present
            if rec["rejected_trial"]:
                rt = rec["rejected_trial"]
                rbytes = self.rejected[rt["offset"] : rt["offset"] + n]
                self.assertEqual(bp.digest(rbytes), rt["sha256"], rec["id"])
                surv = [
                    r
                    for r in rec["relocations"]
                    if r["offset"] not in {x["offset"] for x in rec["rejected_relocations"]}
                ]
                self.assertFalse(
                    bp.compare(rbytes, tbytes, surv)["relocation_qualified"],
                    f"rejected trial unexpectedly passed for {rec['id']}",
                )

            # Reversibility: zeroing all accepted 4-byte fields recovers original compiler body
            rev = bytearray(pbytes)
            for slot in rec["placed_relocations"]:
                so = slot["offset"]
                rev[so : so + 4] = b"\x00\x00\x00\x00"
                # +8-byte shift control must fail against target bytes
                shifted = struct.pack("<i", (slot["destination_va"] + 8) - (s + so + 4))
                self.assertNotEqual(shifted, tbytes[so : so + 4], f"+8 shift unexpectedly matched in {rec['id']}")
            self.assertEqual(bp.digest(bytes(rev)), rec["prior_source_body_sha256"], rec["id"])

            # 1-bit corruption control on first placed field must fail byte_progress.compare
            corrupt = bytearray(pbytes)
            corrupt[rec["placed_relocations"][0]["offset"]] ^= 0x01
            self.assertFalse(
                bp.compare(bytes(corrupt), tbytes, rec["relocations"])["relocation_qualified"],
                f"1-bit corruption did not fail for {rec['id']}",
            )

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = _load_sharded_registry(ROOT)
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json" for w in reg["windows"]
        )
        if already_integrated:
            cov = bp.load_coverage(ROOT, "research/byte-windows.json", comps)
            assets_cov = cov["components"]["assets"]
            self.assertGreaterEqual(assets_cov["raw_equal_windows"], 111)
            self.assertGreaterEqual(assets_cov["windows"], 241)
            return

        # Pre-sync staged validation: apply delta in a temporary registry file inside work/i3908
        _placed, _rejected, _comp, delta = self.mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        staged = json.loads(json.dumps(reg))
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for i, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][i] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 140)

        stage_dir = ROOT / "work/i3908"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            rel_stage = str(Path(tf.name).relative_to(ROOT))
            cov = bp.load_coverage(ROOT, rel_stage, comps)
            assets_cov = cov["components"]["assets"]
            self.assertGreaterEqual(assets_cov["windows"], 241)
            self.assertGreaterEqual(assets_cov["bytes"], 50479)
            self.assertGreaterEqual(assets_cov["raw_equal_windows"], 111)
            self.assertEqual(assets_cov["relocation_qualified_windows"], assets_cov["windows"])

            # Post-merge idempotency: running rebuild against already-merged registry matches byte-for-byte
            placed2, rejected2, comp2, _delta2 = self.mod.run_placement(ROOT, Path(tf.name))
            self.assertEqual(placed2, self.placed)
            self.assertEqual(rejected2, self.rejected)
            self.assertEqual(comp2["summary"], self.comp["summary"])


if __name__ == "__main__":
    unittest.main()
