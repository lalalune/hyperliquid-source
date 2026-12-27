"""Regression tests for RE-007-node115-stream-e2-debug-byte-matches."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-007-node115-stream-e2-debug-byte-matches"
VERIFY_PY = PACKET / "verify.py"
RECORDS_PATH = PACKET / "records.json"


class TestStreamE2DebugByteMatches115(unittest.TestCase):
    def test_verify_self_test_passes_and_summary_matches(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_PY), "--self-test"],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: 36/36 relocation-qualified", proc.stdout)
        rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rec["summary"]["window_count"], 36)
        self.assertEqual(rec["summary"]["total_bytes"], 8901)
        self.assertEqual(
            set(rec["summary"]["by_component"].keys()),
            {"risk", "vaults", "l1-shared", "action-wire", "exchange"},
        )

    def test_counted_and_named_peer_windows_still_reject_overlap(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_verifier", VERIFY_PY)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        own = [{"start_va": "0x100", "end_va": "0x110", "label": "local"}]
        row = {"start": 0x10f, "end": 0x120}
        with tempfile.TemporaryDirectory() as tmp:
            verifier.REPO = Path(tmp)
            verifier.BYTE_WINDOWS_PATH = Path(tmp) / "byte-windows.json"
            peer = Path(tmp) / "research/work-items/peer/records.json"
            peer.parent.mkdir(parents=True)
            for packet in ([row], {"windows": [row]}, {"records": [row]},
                           {"windows": {"named": row}}, {"windows": 1, "records": [row]},
                           {"windows": 1, "rows": [row]},
                           {"windows": 1, "rows": [{"start": "0x10f", "size": 17}]},
                           {"windows": 1, "window": row},
                           {"windows": 1, "0x10f": {"length": 17}},
                           {"windows": 1, "target_hex": "00", "frames": {
                               "0x10f": {"size": 17, "sha256": hashlib.sha256(b"\0").hexdigest()},
                               "0x200": {"size": 17, "sha256": "0" * 64}}}):
                with self.subTest(packet=packet):
                    peer.write_text(json.dumps(packet), encoding="utf-8")
                    with self.assertRaisesRegex(AssertionError, "overlap.*peer"):
                        verifier.check_disjointness(own, {})
            for packet in ({"windows": 2, "records": [row]}, {"windows": 0, "rows": [row]},
                           {"windows": 1}, {"windows": 1, "rows": {}}, {"windows": 2, "window": row},
                           {"windows": 2, "0x10f": {"length": 17}},
                           {"windows": 1, "target_hex": "00", "frames": {"0x10f": {"size": 17, "sha256": "0" * 64}}}):
                peer.write_text(json.dumps(packet), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "window count"):
                    verifier.check_disjointness(own, {})

    def test_repeated_measurement_needs_the_one_registered_row(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_repeats", VERIFY_PY)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        body = "ab" * 32
        own = [{"start_va": "0x100", "end_va": "0x110", "label": "local", "target_sha256": body}]
        row = {"id": "node115-local", "target": "node115", "start": 0x100, "end": 0x110, "target_body_sha256": body}
        again = {"start": "0x100", "bytes": 16}
        with tempfile.TemporaryDirectory() as tmp:
            verifier.REPO = Path(tmp)
            verifier.BYTE_WINDOWS_PATH = Path(tmp) / "research/byte-windows.json"
            peer = Path(tmp) / "research/work-items/peer/records.json"
            peer.parent.mkdir(parents=True)

            def check(registered, measured):
                verifier.BYTE_WINDOWS_PATH.write_text(json.dumps({"schema_version": 1, "windows": registered}))
                peer.write_text(json.dumps([measured]))
                verifier.check_disjointness(own, {})

            check([row], again)
            check([row], dict(again, target_sha256=body))
            for registered, measured in (([], again), ([dict(row, target_body_sha256="0" * 64)], again),
                                         ([row], dict(again, target_sha256="0" * 64)),
                                         ([row], dict(again, bytes=15)), ([row], dict(again, start="0x108"))):
                with self.subTest(registered=registered, measured=measured):
                    with self.assertRaisesRegex(AssertionError, "overlap.*peer"):
                        check(registered, measured)

    def test_reports_with_a_special_rule_are_never_repeats(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_own_rules", VERIFY_PY)
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        body = "ab" * 32
        own = [{"start_va": "0x100", "end_va": "0x110", "label": "local", "target_sha256": body}]
        row = {"id": "node115-local", "target": "node115", "start": 0x100, "end": 0x110, "target_body_sha256": body}
        again = {"start": "0x100", "bytes": 16}
        placed = dict(again, object_sha256="cd" * 32, placed_sha256=body)
        cases = [(name, again, True) for name in (*verifier.CITATIONS, "RE-001-node115-l1shared-high-rates",
                                                  "RE-010-i3925-vaults-debug-tables")]
        cases += [("RE-010-i3925-vaults-later", placed, True), ("RE-010-i3925-vaults-later", again, False),
                  ("RE-009-later", placed, False)]
        for packet, measured, refused in cases:
            with self.subTest(packet=packet, measured=measured), tempfile.TemporaryDirectory() as tmp:
                verifier.REPO = Path(tmp)
                verifier.BYTE_WINDOWS_PATH = Path(tmp) / "research/byte-windows.json"
                peer = Path(tmp) / "research/work-items" / packet / "records.json"
                peer.parent.mkdir(parents=True)
                verifier.BYTE_WINDOWS_PATH.write_text(json.dumps({"schema_version": 1, "windows": [row]}))
                peer.write_text(json.dumps([measured]))
                if refused:
                    with self.assertRaisesRegex(AssertionError, "overlap.*" + packet):
                        verifier.check_disjointness(own, {})
                else:
                    verifier.check_disjointness(own, {})

    def test_placed_vaults_records_restate_the_same_bodies(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_placements", VERIFY_PY)
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        db = v.load_registry(REPO)
        owners = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        local = {int(w["start_va"], 16): w for w in json.loads(RECORDS_PATH.read_bytes())["windows"]}
        built = v.compile_source(v.SRC_PATH, v.COMPILE_FLAGS)
        cited = set(v.CITATIONS[v.VAULTS][1].values())
        for packet, starts in (("RE-010-i3925-vaults-debug-tables", cited),
                               ("RE-010-i3925-vaults-user-state-diagnostic", {0x44DBAB0})):
            peer = PACKET.parent / packet / "records.json"
            raw = peer.read_bytes()
            doc = json.loads(raw)
            sites = {r["start"]: i for i, r in enumerate(doc["records"]) if r["start"] in cited}
            self.assertEqual(set(sites), starts)
            for start, i in sites.items():
                row, owner = local[start], v.before_fields(owners[start])

                def matches(position=i, evidence=raw, registration=owner, **fields):
                    report = json.loads(evidence)
                    report["records"][i].update(fields)
                    evidence = json.dumps(report).encode() if fields else evidence
                    return v.same_table_placement(row, built, peer, position, report, evidence, registration, db)

                with self.subTest(packet=packet, start=hex(start)):
                    self.assertTrue(v.has_own_rule(peer, doc["records"][i]))
                    self.assertTrue(matches())
                    self.assertFalse(matches(position=i + 1))
                    self.assertFalse(matches(object_sha256="0" * 64))
                    self.assertFalse(matches(placed_sha256="0" * 64))
                    self.assertFalse(matches(end=doc["records"][i]["end"] - 1))
                    self.assertFalse(matches(registration=dict(owner, source={})))
                    self.assertFalse(matches(registration=dict(owner, target_body_sha256="0" * 64)))

    def test_high_rate_probe_is_the_same_compiler_body(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_rates", VERIFY_PY)
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        db = v.load_registry(REPO)
        owners = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        local = {int(w["start_va"], 16): w for w in json.loads(RECORDS_PATH.read_bytes())["windows"]}
        peer = PACKET.parent / "RE-001-node115-l1shared-high-rates" / "records.json"
        raw = peer.read_bytes()
        doc = json.loads(raw)
        body = peer.with_name("bodies.bin").read_bytes()
        self.assertEqual(len(doc["records"]), 4)
        for i, r in enumerate(doc["records"]):
            row, owner = local[r["start"]], v.before_fields(owners[r["start"]])
            offset = r["source_offset"]
            code = body[offset:offset + row["size"]]

            def matches(data=code, fields=row["relocation_offsets"], registration=owner, evidence=raw):
                built = {row["compiled_section"]: (data, fields)}
                return v.same_rate_body(row, built, peer, i, doc, evidence, registration, db)

            with self.subTest(start=row["start_va"]):
                self.assertTrue(matches())
                self.assertFalse(matches(bytes([code[0] ^ 1]) + code[1:]))
                self.assertFalse(matches(fields=row["relocation_offsets"][1:]))
                self.assertFalse(matches(registration=dict(owner, target_body_sha256="0" * 64)))
                self.assertFalse(matches(registration=dict(owner, id="different-owner")))
                self.assertFalse(matches(registration=dict(owner, relocations={})))
                self.assertFalse(matches(evidence=raw + b" "))

    def test_only_authenticated_unwind_and_census_citations(self) -> None:
        spec = importlib.util.spec_from_file_location("stream_e2_citations", VERIFY_PY)
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        db = v.load_registry(REPO)
        owners = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        local = {int(w["start_va"], 16): w for w in json.loads(RECORDS_PATH.read_bytes())["windows"]}
        built = v.compile_source(v.SRC_PATH, v.COMPILE_FLAGS)
        count = 0
        for packet, (_, sites) in v.CITATIONS.items():
            peer = PACKET.parent / packet / "records.json"
            raw = peer.read_bytes()
            doc = json.loads(raw)
            for i, start in sites.items():
                owner = v.before_fields(owners[start])
                row = local[start]
                section = row["compiled_section"]
                code, fields = built[section]

                def matches(body=code, offsets=fields, position=i, path=peer, evidence=raw,
                            registration=owner, registry=db, window=row, report=doc):
                    return v.same_citation(window, {section: (body, offsets)}, path, position,
                                           report, evidence, registration, registry)

                with self.subTest(start=hex(start)):
                    self.assertTrue(matches())
                    self.assertFalse(matches(body=bytes([code[0] ^ 1]) + code[1:]))
                    self.assertFalse(matches(offsets=fields[1:]))
                    self.assertFalse(matches(position=i + 1))
                    self.assertFalse(matches(path=peer.parent / "other.json"))
                    self.assertFalse(matches(evidence=raw + b" "))
                    self.assertFalse(matches(report=dict(doc, target_sha256="0" * 64)))
                    self.assertFalse(matches(window=dict(row, end_va=hex(owner["end"] - 1))))
                    self.assertFalse(matches(registration=dict(owner, id="unrelated")))
                    self.assertFalse(matches(registration=dict(owner, target_body_sha256="0" * 64)))
                    self.assertFalse(matches(registration=dict(owner, relocations={})))
                    self.assertFalse(matches(registry=dict(db, evidence_sha256={})))
                    if packet != v.RATES:
                        self.assertFalse(matches(registration=dict(owner, prior_candidate={})))
                count += 1
        self.assertEqual(count, 7)

    def test_manifest_and_forbid_unsafe(self) -> None:
        src = (PACKET / "main.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-stream-e2-debug-byte-matches/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'main.rs', 'records.json', 'verify.py'])
        subprocess.run(
            ["sha256sum", "-c", "MANIFEST.sha256"],
            cwd=str(PACKET),
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )


if __name__ == "__main__":
    unittest.main()
