"""Offline validation for the two complete node #115 decimal w2 schedules."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PKT = ROOT / "research/work-items/RE-010-node115-decimal-w2-schedules-identity"
BASE = PKT.relative_to(ROOT).as_posix()
IDS = [
    "node115-i3914-l1-shared-decimal-scaler-w2a-274b760",
    "node115-i3914-l1-shared-decimal-scaler-w2b-57c70c0",
]
EXPECTED = [
    {
        "name": "w2a", "start": 0x274B760, "end": 0x274B889,
        "raw": 289, "drop": "0x277e390", "fde": 13966776,
        "body": "7fdd5cb9ef901c9af226c413f204031b2210960485691ccd0a4db65024dfc0d9",
    },
    {
        "name": "w2b", "start": 0x57C70C0, "end": 0x57C71E9,
        "raw": 288, "drop": "0x57e1600", "fde": 16328080,
        "body": "26f679d9972ec7a46142b227b77264718966c1859f06fc28f7d29191820ae425",
    },
]


class DecimalW2SchedulesIdentity115Test(unittest.TestCase):
    def test_static_replay_fde_relocations_got_and_determinism(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py")],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            "PASS w2a: 297/297 extent; 285/285 non-relocation; raw 289/297; "
            "relocation_qualified=True", proc.stdout,
        )
        self.assertIn(
            "PASS w2b: 297/297 extent; 285/285 non-relocation; raw 288/297; "
            "relocation_qualified=True", proc.stdout,
        )
        self.assertIn("PASS: two deterministic offline builds; 864 controls rejected", proc.stdout)

        rec = json.loads((PKT / "records.json").read_text())
        self.assertEqual(
            rec["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        self.assertEqual(rec["rustc"], "rustc 1.95.0 (59807616e 2026-04-14)")
        self.assertEqual(rec["builds"], 2)
        self.assertEqual(rec["profile"], {
            "opt_level": 3, "lto": False, "codegen_units": 16, "overflow_checks": True,
        })
        self.assertEqual(rec["target_scaler"], {
            "got_slot": "0x64e6468", "relative_addend": "0x421e9d0",
        })
        self.assertEqual(rec["candidate"]["size"], 297)
        self.assertEqual(
            rec["candidate"]["body_sha256"],
            "e3cace744163f7c35b573e20294b7859b00e9fea99de1783f64da7052bd1a835",
        )
        self.assertEqual(rec["negative_controls"], {
            "target_twin_rejected": 288,
            "candidate_twin_comparisons_rejected": 576,
            "total_rejected": 864,
        })
        self.assertEqual(rec["target_twin_non_relocation_equal_bytes"], 285)
        self.assertFalse(rec["limitations"]["whole_component_gate"])

        for window, expected in zip(rec["target_windows"], EXPECTED):
            self.assertEqual(window["name"], expected["name"])
            self.assertEqual((int(window["start"], 16), int(window["end"], 16)),
                             (expected["start"], expected["end"]))
            self.assertEqual(window["size"], 297)
            self.assertEqual(window["body_sha256"], expected["body"])
            self.assertEqual(window["fde"]["fde"], expected["fde"])
            self.assertEqual(window["fde"]["cie"], 13266648)
            self.assertEqual((window["fde"]["start"], window["fde"]["end"]),
                             (expected["start"], expected["end"]))
            self.assertEqual(window["comparison"], {
                "extent_match": True,
                "relocation_qualified": True,
                "raw_equal_bytes": expected["raw"],
                "raw_compared_bytes": 297,
                "non_relocation_equal_bytes": 285,
                "non_relocation_compared_bytes": 285,
                "masked_disp32_offsets": [0x17, 0x47, 0xB4],
            })
            self.assertEqual(window["fields"], [
                {"offset": 0x17, "width": 4, "kind": 41, "addend": -4,
                 "target_va": "0x64e6468"},
                {"offset": 0x47, "width": 4, "kind": 4, "addend": -4,
                 "target_va": expected["drop"]},
                {"offset": 0xB4, "width": 4, "kind": 4, "addend": -4,
                 "target_va": expected["drop"]},
            ])

    def test_registrations_are_pinned_complete_and_nonoverlapping(self) -> None:
        registry = byte_progress.load_registry(ROOT)
        evidence = f"{BASE}/records.json"
        def _walk_prior(w, ev):
            cur = w
            while cur.get("evidence") != ev and isinstance(cur.get("prior_candidate"), dict):
                cur = cur["prior_candidate"]
            return cur
        rows = [_walk_prior(w, evidence) for w in registry["windows"] if _walk_prior(w, evidence).get("evidence") == evidence]
        self.assertEqual([w["id"] for w in rows], IDS)
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("body.bin", "records.json"):
            path = f"{BASE}/{name}"
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), pins[path])

        for index, (row, expected) in enumerate(zip(rows, EXPECTED)):
            self.assertEqual(row["target"], "node115")
            self.assertEqual(row["component"], "l1-shared")
            self.assertEqual((row["start"], row["end"]), (expected["start"], expected["end"]))
            self.assertEqual(row["target_body_sha256"], expected["body"])
            self.assertEqual(row["source"], {
                "path": f"{BASE}/body.bin", "encoding": "binary", "offset": 0, "length": 297,
                "body_sha256": "e3cace744163f7c35b573e20294b7859b00e9fea99de1783f64da7052bd1a835",
            })
            self.assertEqual(row["relocations"], {
                "path": evidence, "pointer": ["target_windows", index, "fields"],
            })
            overlaps = [w["id"] for w in registry["windows"]
                        if w["id"] not in IDS and w["target"] == "node115"
                        and w["start"] < row["end"] and row["start"] < w["end"]]
            self.assertEqual(overlaps, [])

    def test_manifest_and_dependency_closure(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-decimal-w2-schedules-identity/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/dep/Cargo.toml', 'probe/dep/src/lib.rs', 'probe/src/main.rs', 'probe/wrapper/Cargo.toml', 'probe/wrapper/src/lib.rs', 'records.json', 'verify.py'])
        rows = {}
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            expected, rel = line.split(None, 1)
            self.assertNotIn(rel, rows)
            rows[rel] = expected
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), expected, rel)
        packet_files = {
            p.relative_to(PKT).as_posix() for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(set(rows), packet_files)
        locks = list((PKT / "probe").rglob("Cargo.lock"))
        self.assertTrue(locks)
        for lock in locks:
            self.assertNotIn("registry+https", lock.read_text())


if __name__ == "__main__":
    unittest.main()
