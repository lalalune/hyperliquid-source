#!/usr/bin/env python3
"""Identity tests for tools/rmp_signable_window.py.

Positive controls use a synthetic ELF image, the recorded packet
evidence shape, and a real local ELF image (/bin/ls); negative
controls cover every alias the validated identity reader rejects.
No pinned binary is required.
"""
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "rmp_signable_window", ROOT / "tools" / "rmp_signable_window.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


def synthetic_elf(machine=0x3E, ei_class=2, ei_data=1, names=b"\x00.rodata\x00.shstrtab\x00",
                  rodata_name_off=1, rodata_type=1, rodata_size=16,
                  rodata_flags=2):
    ehdr = bytearray(0x40)
    ehdr[:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = ei_class, ei_data, 1
    struct.pack_into("<HI", ehdr, 0x12, machine, 1)
    body = b"hello\x00world\x00\x00\x00\x00"
    shoff = 0x40 + len(body) + len(names)
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 64, 3, 2)
    struct.pack_into("<H", ehdr, 0x34, 0x40)
    shdr = tool.SHDR
    rows = [bytes(64),
            shdr.pack(rodata_name_off, rodata_type, rodata_flags, 0x430400, 0x40,
                      rodata_size, 0, 0, 1, 0),
            shdr.pack(9, 3, 0, 0, 0x40 + len(body), len(names), 0, 0, 1, 0)]
    return bytes(ehdr) + body + names + b"".join(rows)


OBSERVED = {
    "target": {"sha256": tool.TARGET_SHA256, "bytes": tool.TARGET_BYTES},
    "sections": {
        ".rodata": {"addr": hex(tool.RODATA["addr"]),
                    "offset": hex(tool.RODATA["offset"]),
                    "size": tool.RODATA["size"]},
        ".data.rel.ro": {"addr": hex(tool.DATAREL["addr"]),
                         "offset": hex(tool.DATAREL["offset"]),
                         "size": tool.DATAREL["size"]},
    },
    "printable_runs": {".rodata": 1536525, ".data.rel.ro": 18683,
                       "total": 1555208},
    "run_counts": {"l1/": 77, "bincode": 6, "rmp_signable": 1},
    "path_record": {"va": "0x4470c4", "file_offset": "0x4470c4",
                    "length": 29, "text": "l1/src/action/rmp_signable.rs"},
}


class IdentityTest(unittest.TestCase):
    def assertRejected(self, func, *args, **kwargs):
        with self.assertRaises(AssertionError):
            func(*args, **kwargs)

    def test_synthetic_elf_positive(self):
        blob = synthetic_elf()
        table = tool.section_table(blob)
        self.assertEqual(table[".rodata"],
                         {"addr": 0x430400, "offset": 0x40, "size": 16})
        sec, body = tool.section_bytes(bytearray(blob), table, ".rodata")
        self.assertEqual(bytes(body), b"hello\x00world\x00\x00\x00\x00\x00")
        self.assertEqual(tool.printable_runs(body), [(0, 5), (6, 11)])

    def test_real_elf_positive(self):
        blob = Path("/bin/ls").read_bytes()
        table = tool.section_table(blob)
        self.assertIn(".text", table)
        sec, body = tool.section_bytes(blob, table, ".text")
        self.assertEqual(len(body), sec["size"])

    def test_elf_identity_rejected(self):
        for kwargs in ({"machine": 0x28}, {"ei_class": 1}, {"ei_data": 2}):
            self.assertRejected(tool.section_table, synthetic_elf(**kwargs))
        self.assertRejected(tool.section_table, "not bytes")
        self.assertRejected(tool.section_table, [0x7F, 0x45])
        self.assertRejected(tool.section_table, b"\x7fELF" + bytes(60))

    def test_section_name_identity(self):
        # Name offset past the string table, non-ASCII name, and a
        # file-backed section past EOF were silently dropped/aliased.
        self.assertRejected(tool.section_table,
                            synthetic_elf(rodata_name_off=999))
        self.assertRejected(tool.section_table,
                            synthetic_elf(names=b"\x00.r\xffdata\x00.shstrtab\x00"))
        self.assertRejected(tool.section_table,
                            synthetic_elf(rodata_size=10 ** 6))
        # A NOBITS or non-allocated .rodata alias at the pinned
        # coordinates holds no loaded file bytes to census.
        self.assertRejected(tool.section_table,
                            synthetic_elf(rodata_type=8))
        self.assertRejected(tool.section_table,
                            synthetic_elf(rodata_flags=0))

    def test_section_bytes_identity(self):
        blob = synthetic_elf()
        table = tool.section_table(blob)
        for bad in ({"addr": 0, "offset": True, "size": 2},
                    {"addr": 0, "offset": 0, "size": 2.0},
                    {"addr": 0, "offset": 0},
                    {"addr": 0, "offset": -1, "size": 2}):
            self.assertRejected(tool.section_bytes, blob,
                                {".rodata": bad}, ".rodata")
        self.assertRejected(tool.section_bytes, blob, table, b".rodata")
        self.assertRejected(tool.section_bytes, blob, [], ".rodata")

    def test_printable_runs_identity(self):
        self.assertEqual(tool.printable_runs(bytearray(b"ab\x00c")),
                         [(0, 2), (3, 4)])
        for bad in ("ab", [65, 66], None, 5):
            self.assertRejected(tool.printable_runs, bad)

    def test_path_record(self):
        body = bytes(10) + b"\x00" + tool.PATH_TEXT + b"\x00"
        record = tool.path_record(bytearray(body), tool.PATH_VA - 11, 0x100)
        self.assertEqual(record["length"], 29)
        self.assertEqual(record["text"], "l1/src/action/rmp_signable.rs")
        self.assertRejected(tool.path_record, body, True, 0)
        self.assertRejected(tool.path_record, body, tool.PATH_VA - 11, 0.0)
        self.assertRejected(tool.path_record, "x" * 50, tool.PATH_VA - 11, 0)

    def test_authenticate_and_sha_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob"
            path.write_bytes(b"abc")
            self.assertEqual(tool.sha256_file(path),
                             hashlib.sha256(b"abc").hexdigest())
        self.assertRejected(tool.sha256_file, "/etc/hostname")
        self.assertRejected(tool.authenticate, 1)
        self.assertRejected(tool.authenticate, "before", "00")
        self.assertRejected(tool.authenticate, "before",
                            tool.TARGET_SHA256, True)
        self.assertRejected(tool.authenticate, "before",
                            tool.TARGET_SHA256.upper(), tool.TARGET_BYTES)

    def test_expect_error_identity(self):
        def boom():
            raise AssertionError("recorded rejection")
        tool.expect_error("control", boom, "recorded")
        # Empty needle matched every message; non-callable/non-str too.
        self.assertRejected(tool.expect_error, "control", boom, "")
        self.assertRejected(tool.expect_error, "control", None, "x")
        self.assertRejected(tool.expect_error, 1, boom, "x")

    def test_flatten_identity(self):
        out = []
        tool.flatten({"b": {"c": 1}, "a": "x"}, (), out)
        self.assertEqual(out, [(("a",), "x"), (("b", "c"), 1)])
        for bad in ({1: "a"}, {1: "a", "b": 2}, {"a": {2: "x", "b": 1}},
                    {"a": True}, {"a": 1.0}, {"a": None},
                    {"a": [1]}, []):
            self.assertRejected(tool.flatten, bad, (), [])
        self.assertRejected(tool.flatten, {"a": 1}, ("a", 1), [])
        self.assertRejected(tool.flatten, {"a": 1}, (), {})

    def _evidence(self, tmp, payload):
        path = Path(tmp) / "evidence.json"
        path.write_text(payload if isinstance(payload, str)
                        else json.dumps(payload), encoding="utf-8")
        return path

    def test_compare_evidence_positive(self):
        evidence = dict(OBSERVED, schema_version=1, task="RE-005")
        with tempfile.TemporaryDirectory() as tmp:
            old = tool.EVIDENCE
            tool.EVIDENCE = self._evidence(tmp, evidence)
            try:
                tool.compare_evidence(OBSERVED)
            finally:
                tool.EVIDENCE = old

    def test_compare_evidence_aliases_rejected(self):
        base = dict(OBSERVED, schema_version=1, task="RE-005")
        variants = [
            dict(base, schema_version=1.0),
            dict(base, schema_version=True),
            dict(base, extra="ignored"),
            dict(base, target={"sha256": tool.TARGET_SHA256, "bytes": True}),
            dict(base, run_counts={"l1/": 77.0, "bincode": 6,
                                   "rmp_signable": 1}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            old = tool.EVIDENCE
            try:
                for variant in variants:
                    tool.EVIDENCE = self._evidence(tmp, variant)
                    self.assertRejected(tool.compare_evidence, OBSERVED)
                dup = ('{"schema_version": 1, "schema_version": 1, '
                       '"task": "RE-005"}')
                tool.EVIDENCE = self._evidence(tmp, dup)
                self.assertRejected(tool.compare_evidence, OBSERVED)
                tool.EVIDENCE = self._evidence(
                    tmp, '{"schema_version": NaN, "task": "RE-005"}')
                self.assertRejected(tool.compare_evidence, OBSERVED)
            finally:
                tool.EVIDENCE = old
        self.assertRejected(tool.compare_evidence, [])

    def test_main_argv_identity(self):
        self.assertEqual(tool.main(["--bogus"]), 2)
        self.assertRejected(tool.main, [1])
        self.assertRejected(tool.main, "--bogus")

    def test_constants_exact(self):
        tool._validate_tables()
        self.assertEqual(sum(tool.EXPECTED_RUNS.values()),
                         tool.EXPECTED_TOTAL_RUNS)


if __name__ == "__main__":
    unittest.main()
