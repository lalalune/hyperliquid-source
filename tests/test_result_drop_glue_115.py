import copy
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-result-drop-glue"
SPEC = importlib.util.spec_from_file_location("result_drop_glue_verify", PACKET / "verify.py")
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


class ResultDropGlue115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Authenticate and independently replay the complete packet exactly once.
        cls.replay = evidence.replay(ROOT)
        cls.original = evidence.load_json(PACKET / "comparison.json")
        cls.target_data = (ROOT / evidence.TARGET_REL).read_bytes()
        cls.target = evidence.Elf(cls.target_data)
        cls.wrapper_source = (PACKET / "bodies.bin").read_bytes()
        cls.wrappers = {
            spec["type"]: cls.target.read_va(spec["wrapper_start"], 66)[0]
            for spec in evidence.CASE_SPECS
        }
        cls.windows = evidence.load_all_windows(ROOT)
        cls.archive_rows = {}
        for spec in evidence.CASE_SPECS:
            census = evidence.load_json(ROOT / spec["census"])
            record = census["windows"][spec["census_index"]]
            bodies = (ROOT / spec["census_bodies"]).read_bytes()
            source = bodies[record["offset"]:record["offset"] + spec["payload_length"]]
            target = cls.target.read_va(spec["payload_start"], spec["payload_length"])[0]
            cls.archive_rows[spec["type"]] = (record, source, target)

    def assertRejected(self, function, *args):
        with self.assertRaises(ValueError):
            function(*args)

    def test_accepted_results_counts_and_destination_closure(self):
        self.assertEqual(self.replay["accepted_count"], 2)
        self.assertEqual(self.replay["remaining_unsolved_tag2_payloads"], 14)
        self.assertFalse(self.replay["fresh_rebuild_performed"])
        expected = {
            "Bridge2": (50, 66, 50, 50, 471, 554, 466, 466),
            "HyperEvm": (52, 66, 50, 50, 892, 995, 883, 883),
        }
        for case in self.replay["cases"]:
            values = expected[case["type"]]
            wrapper = case["wrapper"]["comparison"]
            payload = case["payload"]["comparison"]
            self.assertEqual(
                (wrapper["raw_equal_bytes"], wrapper["bytes"],
                 wrapper["equal_non_relocation_bytes"], wrapper["non_relocation_bytes"],
                 payload["raw_equal_bytes"], payload["bytes"],
                 payload["equal_non_relocation_bytes"], payload["non_relocation_bytes"]),
                values,
            )
            self.assertEqual(wrapper["relocation_bytes"], 16)
            self.assertEqual(payload["relocation_bytes"], 88 if case["type"] == "Bridge2" else 112)
            resolved = case["wrapper"]["resolved"]
            self.assertEqual(resolved["switch_destination_local_offsets"], [35, 35, 65, 65, 65, 44, 44])
            self.assertEqual(resolved["io_call_destination"], "0x189e140")
            self.assertEqual(resolved["got"]["slot"], "0x64df4a0")
            self.assertEqual(resolved["got"]["destination"], "0x635de30")
            self.assertEqual(resolved["got"]["raw_qword"], "0x0")
            self.assertTrue(all(row["target_section"] for row in
                                case["wrapper"]["relocation_symbols"][:2]))

    def test_deterministic_replay_and_original_cross_check(self):
        self.assertEqual(evidence.load_json(PACKET / "replay.json"), self.replay)
        evidence.cross_check_original(self.original, self.replay)
        self.assertEqual(len(self.wrapper_source), 66)
        evidence.authenticate_digest(
            self.wrapper_source, evidence.WRAPPER_SOURCE_SHA256, "shared wrapper"
        )
        manifest = (PACKET / "MANIFEST.sha256").read_text()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-result-drop-glue/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'allocator-shim.json', 'bodies.bin', 'bridge/Cargo.lock', 'bridge/Cargo.toml', 'bridge/b/Cargo.toml', 'bridge/b/src/main.rs', 'bridge/l/Cargo.toml', 'bridge/l/src/agents.rs', 'bridge/l/src/bridge.rs', 'bridge/l/src/lib.rs', 'bridge/l/src/records.rs', 'bridge/l/src/small.rs', 'bridge/l/src/votes.rs', 'bridge/u/Cargo.toml', 'bridge/u/src/lib.rs', 'build.sh', 'comparison.json', 'hyperevm/Cargo.lock', 'hyperevm/Cargo.toml', 'hyperevm/b/Cargo.toml', 'hyperevm/b/src/main.rs', 'hyperevm/l/Cargo.toml', 'hyperevm/l/src/lib.rs', 'hyperevm/l/src/node.rs', 'hyperevm/l/src/state.rs', 'hyperevm/p/Cargo.toml', 'hyperevm/p/src/lib.rs', 'hyperevm/u/Cargo.toml', 'hyperevm/u/src/lib.rs', 'replay.json', 'retained/bridge.rcgu.o', 'retained/hyperevm.rcgu.o', 'tikv-jemalloc-sys-decls/Cargo.toml', 'tikv-jemalloc-sys-decls/build.rs', 'tikv-jemalloc-sys-decls/src/env.rs', 'tikv-jemalloc-sys-decls/src/lib.rs', 'verify.py'])
        self.assertIn("retained/bridge.rcgu.o", manifest)
        self.assertIn("retained/hyperevm.rcgu.o", manifest)

    def test_every_target_wrapper_byte_is_authenticated(self):
        for spec in evidence.CASE_SPECS:
            original = self.wrappers[spec["type"]]
            for index in range(66):
                with self.subTest(type=spec["type"], target_offset=index):
                    changed = bytearray(original)
                    changed[index] ^= 1
                    self.assertRejected(
                        evidence.verify_target_wrapper, self.target, spec, bytes(changed)
                    )

    def test_every_source_wrapper_byte_is_authenticated(self):
        masks = set(evidence.validate_relocations(evidence.WRAPPER_RELOCATIONS, 66))
        for index in range(66):
            with self.subTest(source_offset=index):
                changed = bytearray(self.wrapper_source)
                changed[index] ^= 1
                self.assertRejected(
                    evidence.authenticate_digest,
                    bytes(changed), evidence.WRAPPER_SOURCE_SHA256, "mutated source wrapper"
                )
                if index not in masks:
                    for spec in evidence.CASE_SPECS:
                        comparison = evidence.compare_bytes(
                            bytes(changed), self.wrappers[spec["type"]], evidence.WRAPPER_RELOCATIONS
                        )
                        self.assertFalse(comparison["relocation_qualified"])

    def test_masked_source_mutations_do_not_bypass_authentication(self):
        for index in sorted(evidence.validate_relocations(evidence.WRAPPER_RELOCATIONS, 66)):
            with self.subTest(masked_offset=index):
                changed = bytearray(self.wrapper_source)
                changed[index] ^= 1
                for spec in evidence.CASE_SPECS:
                    comparison = evidence.compare_bytes(
                        bytes(changed), self.wrappers[spec["type"]], evidence.WRAPPER_RELOCATIONS
                    )
                    self.assertTrue(comparison["relocation_qualified"])
                self.assertRejected(
                    evidence.authenticate_digest,
                    bytes(changed), evidence.WRAPPER_SOURCE_SHA256, "masked source mutation"
                )

    def test_relocation_definition_mutations_are_rejected(self):
        for index, original in enumerate(evidence.WRAPPER_RELOCATIONS):
            for field in ("offset", "width", "kind", "addend"):
                with self.subTest(relocation=index, field=field):
                    changed = copy.deepcopy(evidence.WRAPPER_RELOCATIONS)
                    if field == "offset":
                        changed[index][field] += 1
                    elif field == "width":
                        changed[index][field] = 8
                    elif field == "kind":
                        changed[index][field] = 2 if changed[index][field] != 2 else 4
                    else:
                        changed[index][field] = 0
                    self.assertRejected(
                        evidence.validate_relocations, changed, 66, evidence.WRAPPER_RELOCATIONS
                    )
        for changed in (
            evidence.WRAPPER_RELOCATIONS[:-1],
            evidence.WRAPPER_RELOCATIONS + [copy.deepcopy(evidence.WRAPPER_RELOCATIONS[-1])],
        ):
            self.assertRejected(evidence.validate_relocations, changed, 66, evidence.WRAPPER_RELOCATIONS)

    def test_redirected_displacements_are_rejected_independently_of_hashes(self):
        for spec in evidence.CASE_SPECS:
            for offset in (5, 22, 40, 61):
                with self.subTest(type=spec["type"], displacement=offset):
                    changed = bytearray(self.wrappers[spec["type"]])
                    displacement = struct.unpack_from("<i", changed, offset)[0]
                    struct.pack_into("<i", changed, offset, displacement + 4)
                    self.assertRejected(evidence.resolve_wrapper, self.target, spec, bytes(changed))

    def test_every_switch_table_byte_is_checked(self):
        for spec in evidence.CASE_SPECS:
            raw, section = self.target.read_va(spec["switch_table"], 28)
            self.assertEqual(section, ".rodata")
            for index in range(28):
                with self.subTest(type=spec["type"], table_offset=index):
                    changed = bytearray(raw)
                    changed[index] ^= 1
                    decoded = evidence.decode_switch(bytes(changed), spec["switch_table"])
                    self.assertRejected(
                        evidence.check_switch, spec, spec["switch_table"], section, decoded
                    )

    def test_every_got_raw_and_addend_byte_is_checked(self):
        for spec in evidence.CASE_SPECS:
            slot = spec["wrapper_start"] + 65 + struct.unpack_from(
                "<i", self.wrappers[spec["type"]], 61
            )[0]
            raw, section = self.target.read_va(slot, 8)
            relocation = self.target.dynamic_relocations()[slot]
            for index in range(8):
                with self.subTest(type=spec["type"], got_raw_offset=index):
                    changed = bytearray(raw)
                    changed[index] ^= 1
                    got = evidence.decode_got(slot, bytes(changed), section, relocation)
                    self.assertRejected(evidence.check_got, got)
                with self.subTest(type=spec["type"], got_addend_offset=index):
                    changed_relocation = copy.deepcopy(relocation)
                    encoded = bytearray(struct.pack("<q", relocation["addend"]))
                    encoded[index] ^= 1
                    changed_relocation["addend"] = struct.unpack("<q", encoded)[0]
                    got = evidence.decode_got(slot, raw, section, changed_relocation)
                    self.assertRejected(evidence.check_got, got)
            missing_relocation = evidence.decode_got(slot, raw, section, None)
            self.assertRejected(evidence.check_got, missing_relocation)

    def test_bad_hashes_and_manifest_tampering_are_rejected(self):
        self.assertRejected(evidence.authenticate_digest, b"not the target", evidence.TARGET_SHA256)
        self.assertRejected(
            evidence.authenticate_digest, self.wrapper_source, "0" * 64, "bad expected hash"
        )
        registry = evidence.load_json(ROOT / "research/byte-windows.json")
        registry["targets"]["node115"]["sha256"] = "0" * 64
        self.assertRejected(evidence.check_evidence_pins, ROOT, registry)
        registry = evidence.load_json(ROOT / "research/byte-windows.json")
        registry["evidence_sha256"][evidence.PACKET_REL + "/bodies.bin"] = "0" * 64
        self.assertRejected(evidence.check_evidence_pins, ROOT, registry)
        manifest = (PACKET / "MANIFEST.sha256").read_text()
        self.assertRejected(evidence.verify_manifest, PACKET, manifest.replace("0", "1", 1))
        self.assertRejected(evidence.verify_manifest, PACKET, manifest + "0" * 64 + "  ../escape\n")
        self.assertRejected(evidence.verify_manifest, PACKET, "")

    def test_missing_duplicate_and_wrongly_provenanced_windows_are_rejected(self):
        evidence.check_window_uniqueness(self.windows)
        for spec in evidence.CASE_SPECS:
            for identifier in (spec["wrapper_id"], spec["payload_id"]):
                with self.subTest(missing=identifier):
                    changed = [row for row in self.windows if row.get("id") != identifier]
                    self.assertRejected(evidence.check_window_uniqueness, changed)
                with self.subTest(duplicate=identifier):
                    row = next(row for row in self.windows if row.get("id") == identifier)
                    self.assertRejected(evidence.check_window_uniqueness, self.windows + [copy.deepcopy(row)])
            with self.subTest(duplicate_extent=spec["payload_id"]):
                row = copy.deepcopy(next(row for row in self.windows if row.get("id") == spec["payload_id"]))
                row["id"] += "-duplicate"
                self.assertRejected(evidence.check_window_uniqueness, self.windows + [row])
        changed = copy.deepcopy(self.windows)
        row = next(row for row in changed if row.get("id") == evidence.CASE_SPECS[0]["wrapper_id"])
        row["source"]["offset"] = 1
        self.assertRejected(evidence.check_window_uniqueness, changed)

    def test_archive_corruption_is_rejected(self):
        mutations = (
            ("start", 1), ("end", 1), ("offset", 1), ("symbol", "corrupt"),
            ("body_sha256", "0" * 64), ("target_body_sha256", "0" * 64),
            ("raw_equal_bytes", 1), ("component", "corrupt"), ("dependency", "corrupt"),
        )
        for spec in evidence.CASE_SPECS:
            record, source, target = self.archive_rows[spec["type"]]
            relocations = evidence.normalize_relocations(record["relocations"])
            evidence.check_archive_record(record, spec, source, target, relocations)
            for field, delta in mutations:
                with self.subTest(type=spec["type"], archive_field=field):
                    changed = copy.deepcopy(record)
                    if isinstance(delta, int):
                        changed[field] += delta
                    else:
                        changed[field] = delta
                    self.assertRejected(
                        evidence.check_archive_record, changed, spec, source, target, relocations
                    )
            changed = copy.deepcopy(record)
            changed["relocations"][0]["addend"] = 0
            self.assertRejected(
                evidence.check_archive_record, changed, spec, source, target, relocations
            )
            self.assertRejected(
                evidence.check_archive_record, record, spec, source[:-1] + bytes([source[-1] ^ 1]),
                target, relocations
            )

    def test_original_comparison_corruption_is_rejected(self):
        mutations = (
            ("target", "/absolute/path"),
            ("accepted_count", 99),
        )
        for field, value in mutations:
            changed = copy.deepcopy(self.original)
            changed[field] = value
            self.assertRejected(evidence.cross_check_original, changed, self.replay)
        changed = copy.deepcopy(self.original)
        changed["cases"][0]["wrapper"]["comparison"]["raw_equal_bytes"] += 1
        self.assertRejected(evidence.cross_check_original, changed, self.replay)
        changed = copy.deepcopy(self.original)
        changed["cases"][1]["wrapper"]["resolved"]["got"]["destination"] = "0x0"
        self.assertRejected(evidence.cross_check_original, changed, self.replay)
        changed = copy.deepcopy(self.original)
        del changed["cases"][0]["payload"]["archive_verification"]["relocations_match"]
        self.assertRejected(evidence.cross_check_original, changed, self.replay)

    def test_malformed_and_truncated_elf_inputs_are_rejected(self):
        malformed = [
            b"",
            self.target_data[:63],
            b"NOPE" + self.target_data[4:64],
            self.target_data[:4] + bytes([1]) + self.target_data[5:64],
            self.target_data[:5] + bytes([2]) + self.target_data[6:64],
        ]
        truncated_table = bytearray(self.target_data[:self.target.section_offset + 64])
        malformed.append(bytes(truncated_table))
        bad_section_offset = bytearray(self.target_data[:64])
        struct.pack_into("<Q", bad_section_offset, 40, len(self.target_data) + 1)
        malformed.append(bytes(bad_section_offset))
        bad_names = bytearray(self.target_data)
        struct.pack_into("<H", bad_names, 62, 0)
        malformed.append(bytes(bad_names))
        for data in malformed:
            with self.subTest(elf_size=len(data)):
                self.assertRejected(evidence.Elf, data)
        object_data = (PACKET / "retained/bridge.rcgu.o").read_bytes()
        self.assertRejected(evidence.Elf, object_data[:64])
        object_elf = evidence.Elf(object_data)
        truncated_sections = object_data[:object_elf.section_offset + 64]
        self.assertRejected(evidence.Elf, truncated_sections)

    def test_extended_section_counts_and_corrupt_symbol_rela_links(self):
        # Minimal ELF64 with extended e_shnum and e_shstrndx, plus one allocated text byte.
        names = b"\0.shstrtab\0.text\0"
        data = bytearray(128 + 3 * 64)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHI", data, 16, 2, 62, 1)
        struct.pack_into("<Q", data, 40, 128)
        struct.pack_into("<HHH", data, 58, 64, 0, 0xFFFF)
        data[64:64 + len(names)] = names
        data[96] = 0x90
        struct.pack_into("<Q", data, 128 + 32, 3)  # section zero sh_size: extended count
        struct.pack_into("<I", data, 128 + 40, 1)  # section zero sh_link: extended names index
        struct.pack_into("<IIQQQQIIQQ", data, 128 + 64,
                         1, 3, 0, 0, 64, len(names), 0, 0, 1, 0)
        struct.pack_into("<IIQQQQIIQQ", data, 128 + 128,
                         11, 1, 0x6, 0x1000, 96, 1, 0, 0, 1, 0)
        parsed = evidence.Elf(bytes(data))
        self.assertEqual(len(parsed.sections), 3)
        self.assertEqual(parsed.read_va(0x1000, 1), (b"\x90", ".text"))
        malformed = bytearray(data)
        struct.pack_into("<Q", malformed, 128 + 32, 0)
        self.assertRejected(evidence.Elf, bytes(malformed))

        object_data = bytearray((PACKET / "retained/bridge.rcgu.o").read_bytes())
        parsed = evidence.Elf(object_data)
        symtab = next(row for row in parsed.sections if row["type"] == evidence.SHT_SYMTAB)
        header = parsed.section_offset + symtab["index"] * 64
        struct.pack_into("<I", object_data, header + 40, len(parsed.sections) + 1)
        broken = evidence.Elf(object_data)
        self.assertRejected(broken.symbols, symtab["index"])
        target_data = bytearray(self.target_data)
        rela = self.target.section_named(".rela.dyn")
        header = self.target.section_offset + rela["index"] * 64
        struct.pack_into("<Q", target_data, header + 56, 0)
        broken = evidence.Elf(target_data)
        self.assertRejected(broken.dynamic_relocations)


if __name__ == "__main__":
    unittest.main()
