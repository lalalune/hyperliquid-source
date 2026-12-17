"""Verification and negative controls for RE-002-i3929-idna-icu-smallvec-impl-serde-census (node #115, Refs #3929)."""
import copy
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-002-i3929-idna-icu-smallvec-impl-serde-census"
PACKET = ROOT / REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RE010 = "research/work-items/RE-010-alt-action-serializers"
# RE-010 registered these impl-serde serialize_uint copies first, from its hex.rs stand-in.
SUPERSEDED = [0x2631490, 0x26315E0, 0x3EE77F0, 0x4E1C360, 0x4E1C600]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_census():
    spec = importlib.util.spec_from_file_location("i8595_idna_is_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class IdnaIcuSmallvecImplSerdeCensus115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_census()
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text, cls.loc_by_va, _, cls.fde_by_start = cls.mod.load_node115_elf(cls.target)

    def test_verify_and_manifest(self):
        self.assertEqual(_sha(self.target), TARGET_SHA256)
        self.assertEqual(self.doc["target_sha256"], TARGET_SHA256)
        self.mod.verify()
        entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(_sha(p.read_bytes()), digest, rel)

    def test_harness_safety_licenses_and_attribution(self):
        for rel in ("harness/lib_conc/src/lib.rs", "harness/bin_conc/src/main.rs"):
            src = (PACKET / rel).read_text()
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        licenses = json.loads((PACKET / "licenses.json").read_text())
        self.assertGreaterEqual(len(licenses), 150)
        for pkg, lic in licenses.items():
            if lic.startswith("NOT-FETCHED"):
                continue
            self.assertNotEqual(lic, "UNKNOWN", pkg)
            self.assertTrue(
                any(
                    k in lic
                    for k in ("MIT", "Apache", "BSD", "Zlib", "Unlicense", "ISC", "0BSD", "CC0", "Unicode", "BSL")
                ),
                pkg,
            )
        for name, ver in (
            ("idna", "1.0.3"),
            ("icu_normalizer", "1.5.0"),
            ("smallvec", "1.13.2"),
            ("impl-serde", "0.4.0"),
        ):
            self.assertIn(f"{name} {ver}", licenses)
        self.assertEqual(self.doc["window_count"], 26)
        self.assertEqual(self.doc["window_count"], len(self.doc["records"]))
        self.assertEqual(self.doc["total_bytes"], 19164)
        self.assertEqual(self.doc["raw_equal_bytes"], 17819)
        self.assertEqual(self.doc["rejected_first_party_location"], 0)
        seen = set()
        for r in self.doc["records"]:
            self.assertEqual(r["dependency"], "vendored-crates")
            self.assertEqual(r["component"], "foundation")
            self.assertTrue(r["id"].startswith("node115-i8595-is-"))
            self.assertNotIn("drop_in_place", r["source_symbol"])
            self.assertNotIn("hl_i3929_conc_", r["source_symbol"])
            self.assertIsNotNone(self.mod.classify_symbol(r["source_symbol"]))
            self.assertNotIn(r["id"], seen)
            seen.add(r["id"])

    def test_negative_controls_rejected(self):
        self.assertIsNone(self.mod.classify_symbol("_ZN4core3ptr13drop_in_place17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN17hl_i3929_conc_lib10probe_idna17h0000000000000000E"))
        self.assertIsNone(self.mod.classify_symbol("_ZN5tokio7runtime4park17h0000000000000000E"))
        self.assertIsNotNone(self.mod.classify_symbol("_ZN10impl_serde9serialize14serialize_uint17hdbf5cd1f54bc57ebE"))
        self.assertTrue(self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"))
        self.assertTrue(self.mod.is_first_party_location("l1/src/exchange.rs:42"))
        self.assertFalse(
            self.mod.is_first_party_location("/home/ubuntu/hl/code_Mainnet/z_vendor/impl-serde/src/serialize.rs:170")
        )

        t_va, t_off = self.text["address"], self.text["offset"]
        for r in self.doc["records"]:
            s, e = r["start"], r["end"]
            body = self.bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
            tgt = self.target[t_off + (s - t_va):t_off + (e - t_va)]
            self.assertTrue(byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"])
            masked = set()
            for rel in r["relocations"]:
                off = rel["offset"]
                masked.update(range(max(0, off - 4), min(len(body), off + 12)))
            flip_i = next(i for i in range(len(body)) if i not in masked)
            bad = bytearray(body)
            bad[flip_i] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], r["id"])
            self.assertNotEqual(self.fde_by_start.get(s + 1), e + 1)
            self.assertEqual(self.fde_by_start.get(s), e)

        loc_rec = next((x for x in self.doc["records"] if x["locations"]), None)
        if loc_rec is not None:
            s = loc_rec["start"]
            poisoned = dict(self.loc_by_va)
            for rel in loc_rec["relocations"]:
                if rel.get("kind", rel.get("type")) == 2:
                    disp = struct.unpack_from("<i", self.target, t_off + (s - t_va) + rel["offset"])[0]
                    tva = s + rel["offset"] + disp - rel["addend"]
                    if tva in poisoned:
                        poisoned[tva] = "/home/ubuntu/hl/code_Mainnet/l1/src/exchange.rs:42"
                        break
            self.assertIsNone(self.mod.check_location_proof(self.target, self.text, poisoned, s, loc_rec["relocations"]))

    def test_staged_byte_progress_load_coverage(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        self.assertEqual(len(delta["windows"]), self.doc["window_count"])
        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prefix = self.mod.WINDOW_PREFIX
        # No registered node115 window of another packet may overlap these, exact spans included.
        existing = [
            (w["start"], w["end"], w["id"])
            for w in bw["windows"]
            if w.get("target") == "node115" and not w["id"].startswith(prefix)
        ]
        for w in delta["windows"]:
            ws, we = w["start"], w["end"]
            for es, ee, eid in existing:
                self.assertTrue(we <= es or ws >= ee, f"{w['id']} overlaps {eid}")
        # Stage the packet's own windows against byte_progress.load_coverage
        bw = {
            "schema_version": 1,
            "targets": {"node115": bw["targets"]["node115"]},
            "evidence_sha256": dict(delta["evidence_sha256"]),
            "windows": list(delta["windows"]),
        }
        (ROOT / "work").mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=ROOT / "work", suffix=".json", mode="w", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(bw, tmp)
        try:
            cov = byte_progress.load_coverage(ROOT, tmp_path.relative_to(ROOT).as_posix(), components)
        finally:
            tmp_path.unlink(missing_ok=True)
        rows = [r for r in cov["windows"] if r["id"].startswith(prefix)]
        self.assertEqual(len(rows), self.doc["window_count"])
        self.assertEqual(sum(r["bytes"] for r in rows), self.doc["total_bytes"])
        self.assertEqual(sum(r["raw_equal_bytes"] for r in rows), self.doc["raw_equal_bytes"])
        self.assertTrue(all(r["relocation_qualified"] for r in rows))
        self.assertTrue(all(r.get("dependency") == "vendored-crates" for r in rows))

    def test_impl_serde_identity_rejects_other_sources(self):
        from unittest import mock

        recs = self.doc["records"]
        self.assertEqual(self.mod.verify_impl_serde_identity(self.target, self.text, recs), 7)
        path, line, _ = self.mod.IMPL_SERDE_LOCATION
        for name, value in (
            ("IMPL_SERDE_LOCATION", (path, line, 23)),
            ("IMPL_SERDE_LOCATION", (path.replace("impl-serde", "primitive-types"), line, 20)),
            ("IMPL_SERDE_TO_HEX_RAW", self.mod.IMPL_SERDE_TO_HEX_RAW + 0x10),
            ("IMPL_SERDE_COPIES", self.mod.IMPL_SERDE_COPIES[:4]),
        ):
            with self.subTest(name=name, value=value), mock.patch.object(self.mod, name, value):
                with self.assertRaises(AssertionError):
                    self.mod.verify_impl_serde_identity(self.target, self.text, recs)

    def test_registry_holds_every_census_window(self):
        delta = self.mod.build_delta(self.doc["records"], _sha(self.bodies), _sha((PACKET / "census.json").read_bytes()))
        prefix = self.mod.WINDOW_PREFIX
        held = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"].startswith(prefix)}
        self.assertEqual(sorted(held), sorted(w["id"] for w in delta["windows"]))
        superseded = []
        for want in delta["windows"]:
            got = dict(held[want["id"]])
            prior = got.pop("prior_candidate", None)
            self.assertEqual(got, want)
            if prior is not None:
                superseded.append(want["start"])
                self.assertEqual(prior["evidence"], f"{RE010}/comparison.json")
                self.assertEqual(prior["source_kind"], "first-party clean-room rebuild")
        self.assertEqual(superseded, SUPERSEDED)

    def test_only_the_superseded_placement_is_exempt(self):
        from unittest import mock

        start = SUPERSEDED[0]
        wid = f"{self.mod.WINDOW_PREFIX}{start:x}"
        row, = [w for w in byte_progress.load_registry(ROOT)["windows"] if w["id"] == wid]
        cmp_rel, bin_rel = f"{RE010}/comparison.json", f"{RE010}/bodies.bin"
        record, = [r for r in json.loads((ROOT / cmp_rel).read_text())["records"] if r["start"] == start]
        # RE-010's hex.rs compiles to this census's impl-serde body, so an equal body proves nothing.
        self.assertEqual(record["source_body_sha256"], row["source"]["body_sha256"])
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(self.mod, "ROOT", Path(tmp)):
            root = Path(tmp)
            for rel in (row["evidence"], bin_rel):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("{}")

            def occupied(window=lambda w: w, pinned=True, **change):
                (root / cmp_rel).write_text(json.dumps(dict(target_sha256=TARGET_SHA256, records=[dict(record, **change)])))
                pins = {rel: _sha((root / rel).read_bytes()) if pinned else "0" * 64
                        for rel in (row["evidence"], cmp_rel, bin_rel)}
                registry = dict(schema_version=1, windows=[window(copy.deepcopy(row))], evidence_sha256=pins)
                (root / "research/byte-windows.json").write_text(json.dumps(registry))
                return self.mod.overlaps_any(self.mod.load_occupied_intervals(), row["start"], row["end"])

            def prior(**change):
                def edit(w):
                    w["prior_candidate"].update(change)
                    return w
                return edit

            self.assertFalse(occupied())
            for name, window, pinned, change in (
                ("no registry entry", lambda w: {k: v for k, v in w.items() if k != "prior_candidate"}, True, {}),
                ("other recorded body", prior(source={"body_sha256": "0" * 64}), True, {}),
                ("other evidence file", prior(evidence=bin_rel), True, {}),
                ("unpinned evidence", lambda w: w, False, {}),
                ("record with an id", lambda w: w, True, {"id": wid}),
                ("other start", lambda w: w, True, {"start": start + 1}),
                ("other end", lambda w: w, True, {"end": row["end"] + 1}),
            ):
                with self.subTest(name):
                    self.assertTrue(occupied(window, pinned, **change))


if __name__ == "__main__":
    unittest.main()
