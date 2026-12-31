"""Fresh replay and corruption controls for central action 90 in node #115."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-010-node115-central-outcome-deploy-tail-dup"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def load_verify():
    spec = importlib.util.spec_from_file_location("central_outcome_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CentralOutcomeDeployTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_verify()
        cls.aw = cls.mod.load_aw()
        cls.img = X.load_image()
        cls.document = json.loads((PACKET / "records.json").read_text())

    def record(self, profile: str) -> dict:
        return next(row for row in self.document["profiles"] if row["profile"] == profile)

    def body(self, profile: str) -> bytes:
        return bytes.fromhex((PACKET / self.mod.PROFILES[profile]["hex"]).read_text().strip())

    @staticmethod
    def fields(record: dict) -> list[tuple]:
        return [(r["offset"], r["kind"], r["addend"], r["symbol"])
                for r in record["relocations"]]

    def validate(self, profile: str, *, body: bytes | None = None,
                 fields: list[tuple] | None = None, target: bytes | None = None) -> dict:
        record = self.record(profile)
        return self.mod.validate_profile(
            self.aw, self.img, profile, record["symbol"],
            self.body(profile) if body is None else body,
            self.fields(record) if fields is None else fields,
            expected_record=record, target=target,
        )

    def target(self) -> bytes:
        return bytes(self.img.blob[self.img.offset(self.mod.START):self.img.offset(self.mod.END)])

    def test_manifest_and_fresh_offline_rebuild(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-central-outcome-deploy-tail-dup/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'baseline.hex', 'disassembly.tsv', 'offline.log', 'outcome_deploy.rs', 'records.json', 'tail-dup-0.hex', 'verify.py'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [line for line in manifest.read_text().splitlines() if line]
        self.assertGreaterEqual(len(lines), 8)
        for line in lines:
            expected, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected,
                             name)
        bodies, fresh, disassembly = self.mod.build_all(self.img)
        self.mod.verify_report((PACKET / "records.json").read_bytes(), fresh)
        self.assertEqual(disassembly, (PACKET / "disassembly.tsv").read_text())
        for profile, body in bodies.items():
            self.assertEqual(body, self.body(profile), profile)
        self.assertFalse(fresh["registered"])
        self.assertTrue(all(not row["registered"] and
                            not row["comparison"]["relocation_qualified"]
                            for row in fresh["profiles"]))

    def test_module_suffix_stays_paired_across_both_negative_profiles(self):
        verify = self.mod.verify_report
        archived = (PACKET / "records.json").read_bytes()
        verify(archived, self.document)
        fresh = copy.deepcopy(self.document)
        fields = [r for row in fresh["profiles"] for r in row["relocations"]]
        pair = [r for r in fields if r["offset"] in (209, 1163)]
        self.assertEqual(len(pair), 4)

        def rename(suffix):
            for r in pair:
                r["symbol"] = r["symbol"].rsplit(".llvm.", 1)[0] + ".llvm." + suffix

        def reject(row, key, value):
            saved, row[key] = row[key], value
            with self.assertRaises(ValueError):
                verify(archived, fresh)
            row[key] = saved

        rename("9072271584768182401")
        verify(archived, fresh)
        reject(pair[0], "symbol", pair[1]["symbol"])
        reject(pair[1], "destination", "0x6493b31")
        reject(pair[0], "offset", 210)
        reject(pair[-1], "symbol", pair[-1]["symbol"][:-1] + "2")
        reject(fresh["profiles"][0]["comparison"], "non_relocation_difference_offsets", [])
        reject(fresh["profiles"][1], "registered", True)
        other = next(r for r in fields if r["offset"] == 1127)
        reject(other, "symbol", other["symbol"] + "0")
        for suffix in ("", "01", "7x", str(1 << 64), other["symbol"].rsplit(".", 1)[1]):
            rename(suffix)
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                verify(archived, fresh)

    def test_authored_root_replaces_shared_root(self) -> None:
        source = self.mod.make_source()
        authored = (PACKET / "outcome_deploy.rs").read_text().rstrip() + "\n"
        self.assertIn(authored, source)
        self.assertEqual(source.count("pub fn e2b_deploy"), 1)
        self.assertIn("Ok(set) => set", source)
        self.assertIn("central_outcome_deploy_tests", source)

    def test_opcode_and_relocation_corruption_rejected(self) -> None:
        # A new non-relocation opcode mismatch must change the exact comparison.
        bad = bytearray(self.body("baseline"))
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            self.validate("baseline", body=bytes(bad))

        # Moving a field or changing its kind/addend is not normalization.
        for index, field_index, value in ((0, 0, 41), (0, 1, 9), (0, 2, 0)):
            fields = self.fields(self.record("baseline"))
            row = list(fields[index])
            row[field_index] = value
            fields[index] = tuple(row)
            with self.assertRaises(ValueError):
                self.validate("baseline", fields=fields)

        # Changing bytes inside a target relocation changes its bound destination.
        bad_target = bytearray(self.target())
        displacement = struct.unpack_from("<i", bad_target, 40)[0]
        struct.pack_into("<i", bad_target, 40, displacement + 0x10)
        with self.assertRaises(ValueError):
            self.validate("baseline", target=bytes(bad_target))

    def test_wrong_handler_and_semantic_immediates_rejected(self) -> None:
        bad_target = bytearray(self.target())
        displacement = struct.unpack_from("<i", bad_target, 822)[0]
        struct.pack_into("<i", bad_target, 822, displacement + 0x10)
        with self.assertRaises(ValueError):
            self.validate("baseline", target=bytes(bad_target))

        for offset in (642, 818, 1080):
            changed = copy.deepcopy(self.img)
            changed.blob = bytearray(changed.blob)
            changed.blob[changed.offset(self.mod.START + offset)] ^= 1
            with self.assertRaises(ValueError, msg=f"semantic offset {offset}"):
                self.mod.static_observations(changed)

        changed_router = copy.deepcopy(self.img)
        changed_router.blob = bytearray(changed_router.blob)
        changed_router.blob[changed_router.offset(self.mod.JUMP_TABLE + self.mod.INDEX * 4)] ^= 1
        with self.assertRaises(ValueError):
            self.mod.static_observations(changed_router)

    def test_every_altered_residual_value_rejected(self) -> None:
        for profile in self.mod.PROFILES:
            for offset in self.mod.PROFILES[profile]["residual"]:
                with self.subTest(profile=profile, offset=offset, side="source"):
                    changed = bytearray(self.body(profile))
                    changed[offset] ^= 1
                    with self.assertRaises(ValueError):
                        self.validate(profile, body=bytes(changed))
                with self.subTest(profile=profile, offset=offset, side="target"):
                    changed = bytearray(self.target())
                    changed[offset] ^= 1
                    with self.assertRaises(ValueError):
                        self.validate(profile, target=bytes(changed))


if __name__ == "__main__":
    unittest.main()
