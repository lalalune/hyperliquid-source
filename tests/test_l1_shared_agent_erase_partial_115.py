"""RE-010 #3914: preserve the partial erase candidate beside its distinct identity reconstruction."""
import copy
import importlib.util
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-erase-partial"
IDENTITY = ROOT / "research/work-items/RE-010-node115-agent-erase-identity"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BODY = "857f8d1b489ea3e02ca94392b0bdb2c2eeda5ad438a38409aafb228386b409ae"
PARTIAL_BODY = "f1a48ba3211ab83178cf0c8088b21745761093078a78f881925e3d83c9b198d3"
IDENTITY_BODY = "de3a9b33fcae79dae8d0f8d6f6999fb1081789bfdb439e38c28986f6f3e51413"
DIFFERENCES = [903, 904, 906, 907, 908, 909, 910, 912, 913, 917]


def verifier(packet):
    spec = importlib.util.spec_from_file_location(packet.name, packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AgentErasePartial115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        for packet, expected in ((PACKET, [1241, 1131, 1141]), (IDENTITY, [1241, 1141, 1141])):
            with self.subTest(packet=packet.name):
                out = subprocess.run([sys.executable, "-B", str(packet / "verify.py")], cwd=ROOT,
                                     capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
                summary, counts = out.stdout.strip().splitlines()[-2:]
                report = json.loads(summary)
                self.assertEqual(json.loads(counts), expected)
                self.assertEqual(report["relocation_sites"], 25)
                self.assertEqual(report["bad_displacements_rejected"], 50)
                self.assertEqual(report["sibling_redirection_rejected"], 0x8e if packet == PACKET else 0x422)
                self.assertEqual(report["archive_sha256"], PARTIAL_BODY if packet == PACKET else IDENTITY_BODY)
                self.assertEqual(report["live_sha256"] == report["archive_sha256"],
                                 not report["changed_offsets"])
                rows = json.loads((packet / "records.json").read_text())["relocations"]
                fields = {r["offset"] + n for r in rows for n in range(4)}
                self.assertLessEqual(set(report["changed_offsets"]), fields)
                self.assertLessEqual(set(report["witness_changes"]), fields)

    def test_records_are_partial(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial")
        self.assertEqual(len(records["relocations"]), 25)
        self.assertFalse(records["comparison"]["relocation_qualified"])
        self.assertEqual(records["comparison"]["non_relocation_difference_offsets"], DIFFERENCES)
        self.assertEqual((records["fde"]["start"], records["fde"]["end"]), (0x3be79a0, 0x3be7e79))

    def assert_identity_registration(self, row):
        self.assertEqual(row["id"], "node115-i3914-l1-shared-agent-erase-3be79a0")
        self.assertEqual((row["target"], row["component"], row["start"], row["end"]),
                         ("node115", "l1-shared", 0x3be79a0, 0x3be7e79))
        self.assertEqual(row["target_body_sha256"], TARGET_BODY)
        prefix = IDENTITY.relative_to(ROOT).as_posix()
        self.assertEqual(row["source"], dict(path=prefix + "/body.bin", encoding="binary",
                                           offset=0, length=1241, body_sha256=IDENTITY_BODY))
        self.assertEqual(row["evidence"], prefix + "/records.json")
        self.assertEqual(row["relocations"], dict(path=prefix + "/records.json", pointer=["relocations"]))

    def test_partial_not_registered_but_distinct_identity_is(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        windows = load_registry(ROOT)["windows"]
        overlaps = [w for w in windows if w.get("target") == "node115"
                    and w["start"] < 0x3be7e79 and w["end"] > 0x3be79a0]
        self.assertEqual(len(overlaps), 1)
        live_row, = overlaps
        id_ev = IDENTITY.relative_to(ROOT).as_posix() + "/records.json"
        row = live_row
        while row["evidence"] != id_ev and "prior_candidate" in row:
            row = row["prior_candidate"]
        self.assertEqual((live_row["start"], live_row["end"], live_row["target_body_sha256"]),
                         (row["start"], row["end"], row["target_body_sha256"]))
        self.assert_identity_registration(row)
        self.assertFalse([w["id"] for w in windows
                          if "/RE-010-node115-agent-erase-partial/" in w["source"]["path"] + w["evidence"]])
        # The partial packet is not promoted or replaced: its distinct bytes remain unregistered.
        self.assertFalse([w for w in windows if w.get("target") == "node115"
                          and (w["source"]["path"] == (PACKET / "body.bin").relative_to(ROOT).as_posix()
                               or w["source"]["body_sha256"] == PARTIAL_BODY)])
        for field, value in (("id", "unrelated"), ("start", row["start"] + 1),
                             ("end", row["end"] - 1), ("target_body_sha256", PARTIAL_BODY),
                             ("evidence", "unrelated/records.json")):
            bad = copy.deepcopy(row)
            bad[field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                self.assert_identity_registration(bad)
        for field, value in (("path", "unrelated/body.bin"), ("offset", 1),
                             ("length", 1240), ("body_sha256", PARTIAL_BODY)):
            bad = copy.deepcopy(row)
            bad["source"][field] = value
            with self.subTest(source=field), self.assertRaises(AssertionError):
                self.assert_identity_registration(bad)
        bad = copy.deepcopy(row)
        bad["relocations"]["pointer"] = ["comparison"]
        with self.assertRaises(AssertionError):
            self.assert_identity_registration(bad)

    def test_both_record_bodies_and_corruption_controls(self):
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("node #115 artifact is unavailable")
        for packet, body_hash, differences in ((PACKET, PARTIAL_BODY, DIFFERENCES),
                                               (IDENTITY, IDENTITY_BODY, [])):
            with self.subTest(packet=packet.name):
                mod = verifier(packet)
                target = mod.target()[0]  # Authenticates the full target, FDE and relocation destinations.
                record = json.loads((packet / "records.json").read_text())
                body = (packet / "body.bin").read_bytes()
                self.assertEqual(record["target_sha256"], SHA)
                self.assertEqual(record["target_body_sha256"], TARGET_BODY)
                self.assertEqual(mod.digest(target), TARGET_BODY)
                self.assertEqual(record["source_body_sha256"], body_hash)
                self.assertEqual(mod.digest(body), body_hash)
                self.assertEqual(len(body), 1241)
                self.assertEqual((record["fde"]["start"], record["fde"]["end"]),
                                 (0x3be79a0, 0x3be7e79))
                rows = record["relocations"]
                self.assertEqual(len(rows), 25)
                self.assertEqual(mod.compare(body, target, rows), record["comparison"])
                self.assertEqual(record["comparison"]["non_relocation_difference_offsets"], differences)
                for offset in (0, 0x100, 0x210, 0x3a0, 0x4c0):
                    bad = bytearray(target)
                    bad[offset] ^= 1
                    self.assertEqual(mod.compare(body, bad, rows)["non_relocation_difference_offsets"],
                                     sorted(differences + [offset]))
                for index in range(25):
                    result = mod.compare(body, target, rows[:index] + rows[index + 1:])
                    self.assertNotEqual(result["non_relocation_difference_offsets"], differences)
                if packet == IDENTITY:
                    self.assertEqual(record["rejected_mutations"], 30)

    def test_all_non_relocation_bytes_pinned_including_partial_differences(self):
        verifier(PACKET)
        from erase_links import same_code
        for packet in (PACKET, IDENTITY):
            original = (packet / "body.bin").read_bytes()
            rows = json.loads((packet / "records.json").read_text())["relocations"]
            fields = {r["offset"] + n for r in rows for n in range(4)}
            self.assertEqual(len(fields), 100)
            self.assertTrue(fields.isdisjoint(DIFFERENCES))
            self.assertEqual(same_code(original, original, rows), [])
            for offset in range(len(original)):
                bad = bytearray(original)
                bad[offset] ^= 1
                if offset in fields:
                    # The code-only check accepts these, but live binding
                    # controls independently reject displaced destinations.
                    self.assertEqual(same_code(original, bad, rows), [offset])
                else:
                    with self.assertRaisesRegex(ValueError, "unmasked erase byte changed"):
                        same_code(original, bad, rows)

    def test_two_layout_records_reconstruct_raw_replays(self):
        verifier(PACKET)
        from erase_links import IMPORTS, CONSTANTS, LOCATIONS, same_code
        runs = json.loads((PACKET / "replay-links.json").read_text())
        self.assertEqual(set(runs), {f"{label}_{kind}" for label in "AB" for kind in ("partial", "identity")})
        for name, run in runs.items():
            packet = PACKET if name.endswith("_partial") else IDENTITY
            mod = verifier(packet)
            archive = (packet / "body.bin").read_bytes()
            rows = json.loads((packet / "records.json").read_text())["relocations"]
            self.assertEqual(run["archive_sha256"], mod.digest(archive))
            self.assertEqual(set(run["links"]), {hex(r["offset"]) for r in rows})
            rebuilt = bytearray(archive)
            for key, field in run["links"].items():
                off = int(key, 16)
                self.assertEqual(archive[off:off+4].hex(), field["published"])
                encoded = bytes.fromhex(field["rebuilt"])
                self.assertEqual(len(encoded), 4)
                dest = int(run["entry"], 16) + off + 4 + int.from_bytes(encoded, "little", signed=True)
                self.assertEqual(hex(dest), field["destination"])
                rebuilt[off:off+4] = encoded
                binding = field["binding"]
                if off in IMPORTS:
                    self.assertEqual(binding[-1] if off == 0x4cf else binding, IMPORTS[off])
                elif off in CONSTANTS:
                    self.assertEqual(binding, CONSTANTS[off].hex())
                elif off in LOCATIONS:
                    self.assertEqual(binding[1:], [202, 26] if off != 0x499 else
                                     [506, 28] if packet == PACKET else [42, 28])
                else:
                    self.assertTrue(binding[1])
            self.assertEqual(run["live_sha256"], mod.digest(rebuilt))
            self.assertEqual(run["changed_offsets"], same_code(archive, rebuilt, rows))
        self.assertNotEqual(runs["A_partial"]["live_sha256"], runs["B_partial"]["live_sha256"])

    def test_checkout_location_mapping_is_narrow(self):
        mod = verifier(PACKET)
        archived = json.loads((PACKET / "records.json").read_text())["probe_locations"]
        actual = [tuple(row) for row in archived]
        for index in (0, 1):
            actual[index] = (str(ROOT) + actual[index][0].removeprefix("/home/user/hl"),
                             actual[index][1], actual[index][2])
        self.assertEqual([list(row) for row in mod.recorded_probe_locations(actual)], archived)
        for index in (0, 1):
            bad = list(actual)
            bad[index] = ("/unrelated/" + Path(actual[index][0]).name, 202, 26)
            with self.assertRaisesRegex(ValueError, "unexpected probe Location path"):
                mod.recorded_probe_locations(bad)
        changed = list(actual)
        changed[0] = (actual[0][0], 203, 27)
        self.assertEqual(mod.recorded_probe_locations(changed)[0][1:], (203, 27))
        self.assertEqual(mod.recorded_probe_locations(actual)[2], actual[2])


if __name__ == "__main__":
    unittest.main()
