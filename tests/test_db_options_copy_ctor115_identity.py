#!/usr/bin/env python3
"""Identity-reader tests for tools/db_options_copy_ctor115.py.

The copy model, the 93-field table, the caller/pad tables and the
2400-case ledger are one identity: exact types in binary widths, no
masked/wrapping spellings, no extra or missing container identity,
and a strictly read ledger. Positive controls pin the committed
packet (cases.tsv digest + recomputation), the default-copy hash,
and section reading of real local ELF images (/bin/ls and the
running interpreter).
"""

import hashlib
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import db_options_copy_ctor115 as m

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / \
    "re-002-node115-rocksdb-db-options-copy-ctor-115"


def _src(**overrides):
    fields = m.default_fields()
    fields.update(overrides)
    return fields


class PositiveControls(unittest.TestCase):
    def test_default_and_variant_copy_exact(self):
        result = m.copy_db_options(m.default_fields())
        self.assertEqual(
            result["image_sha256"],
            "ea59a732051f16d90fc6be9592a41045d12fd8786ba1a215acefb9fbd6c94533")
        self.assertEqual(len(result["fields"]), 93)
        variant = m.copy_db_options(_src(
            max_open_files=-42, env=0x7F0000001000,
            rate_limiter=m._shared(0x3000, 0x4000, 2),
            db_log_dir=b"0123456789abcdef",
            db_paths=[{"path": b"/data/db1", "target_size": 1 << 30}],
            listeners=[None, m._shared(0x3100, 0x4100, 1)]))
        self.assertEqual(variant["fields"]["rate_limiter"]["refcount"], 3)
        self.assertEqual(variant["fields"]["listeners"][0], None)
        self.assertEqual(struct.unpack_from("<i", variant["image"], 0x44)[0],
                         -42)

    @unittest.skipUnless((PACKET / "cases.tsv").is_file(),
                         "committed packet not in this checkout")
    def test_committed_ledger_strict_read_and_manifest(self):
        rows = m.read_cases(PACKET / "cases.tsv")
        self.assertEqual(len(rows), 2400)
        self.assertEqual([r["case_id"] for r in rows[:2]],
                         ["fields-000", "fields-001"])
        self.assertEqual(rows[-1]["case_id"], "bindings-599")
        manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        pinned = {line.split("  ")[1]: line.split("  ")[0]
                  for line in manifest if "  " in line}
        digest = hashlib.sha256(
            (PACKET / "cases.tsv").read_bytes()).hexdigest()
        self.assertEqual(pinned["cases.tsv"], digest)
        self.assertEqual(
            digest,
            "34c30365cb89ed79a2070c13a0bea8d5c8897700cab732c0ce25199eb2cf27a3")

    def test_sections_of_real_local_images(self):
        for path in (Path("/bin/ls"), Path(sys.executable)):
            if not path.is_file():
                continue
            data = path.read_bytes()
            secs = m._sections(data)
            self.assertIn(".text", secs)
            addr, off, size = secs[".text"]
            self.assertGreater(size, 0)
            self.assertEqual(m._va2off(secs, addr), off)
            self.assertEqual(m._read_va(data, secs, addr, 4),
                             data[off:off + 4])

    def test_throw_pads_exact(self):
        with self.assertRaises(m.BadAlloc) as ctx:
            m.copy_db_options(
                _src(db_paths=[{"path": b"0123456789abcdefg",
                                "target_size": 9},
                               {"path": b"s", "target_size": 1}]),
                fail_at="db_paths_copy", fail_index=1)
        self.assertEqual(ctx.exception.prefix_disposed, 1)
        self.assertEqual(ctx.exception.destroyed,
                         ["db_paths:buffer", "statistics", "info_log",
                          "sst_file_manager", "rate_limiter"])


class ScalarIdentity(unittest.TestCase):
    def test_bool_and_width_aliasing_refused(self):
        bad = [
            {"create_if_missing": 1}, {"create_if_missing": 2},
            {"create_if_missing": "true"},
            {"info_log_level": 256}, {"info_log_level": -1},
            {"info_log_level": True},
            {"stats_dump_period_sec": 1 << 32},
            {"max_total_wal_size": 1 << 64},
            {"max_total_wal_size": -1},
            {"max_open_files": 1 << 31},
            {"max_open_files": 1.5},
            {"env": 1 << 64}, {"env": -1}, {"env": False},
            {"env": None}, {"wal_filter": False},
            {"wal_compression": 256},
        ]
        for overrides in bad:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    m.copy_db_options(_src(**overrides))

    def test_scalar_helpers_exact(self):
        self.assertEqual(m._scalar_bytes("bool", True), b"\x01")
        self.assertEqual(m._scalar_bytes("u64", 1), struct.pack("<Q", 1))
        for kind, value in [("bool", 2), ("u8", 256), ("u32", -1),
                            ("i32", 1 << 31), ("u64", 1 << 64),
                            ("bogus", 1)]:
            with self.subTest(kind=kind, value=value):
                with self.assertRaises(ValueError):
                    m._scalar_bytes(kind, value)


class ContainerIdentity(unittest.TestCase):
    def test_fields_exact_set(self):
        fields = _src()
        fields["bogus"] = 1
        with self.assertRaises(ValueError):
            m.copy_db_options(fields)
        fields = _src()
        del fields["env"]
        with self.assertRaises(ValueError):
            m.copy_db_options(fields)
        with self.assertRaises(ValueError):
            m.copy_db_options(list(_src().items()))
        with self.assertRaises(ValueError):
            m.build_image(_src(), "bogus")
        with self.assertRaises(ValueError):
            m.build_image(_src(), 123)

    def test_default_fields_not_aliased_and_result_independent(self):
        try:
            first = m.default_fields()
            first["db_paths"].append({"path": b"x", "target_size": 1})
            first["listeners"].append(m._shared(0x3100, 0x4100, 1))
            self.assertEqual(m.default_fields()["db_paths"], [])
            self.assertEqual(m.default_fields()["listeners"], [])
        finally:
            m.default_fields()["db_paths"].clear()
            m.default_fields()["listeners"].clear()
        src = _src(db_paths=[{"path": b"/data", "target_size": 3}])
        result = m.copy_db_options(src)
        result["fields"]["db_paths"][0]["target_size"] = 99
        self.assertEqual(src["db_paths"][0]["target_size"], 3)

    def test_shared_ptr_identity(self):
        bad = [
            {"obj": True, "ctrl": 0x4000, "refcount": 1},
            {"obj": 0x3000, "ctrl": -1, "refcount": 1},
            {"obj": 0, "ctrl": 0x4000, "refcount": 1},
            {"obj": 0x4000, "ctrl": 0x4000, "refcount": 1},
            {"obj": 0x3000, "ctrl": 0x4000, "refcount": 0},
            {"obj": 0x3000, "ctrl": 0x4000, "refcount": 1 << 70},
            {"obj": 0x3000, "ctrl": 0x4000, "refcount": 1, "extra": 1},
            {"obj": 0x3000, "ctrl": 0x4000},
            [0x3000, 0x4000, 1],
        ]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    m.copy_db_options(_src(rate_limiter=value))
        with self.assertRaises(ValueError):
            m._shared(True, -1, 0)

    def test_string_and_vector_identity(self):
        bad = [
            {"db_log_dir": "hello"},
            {"db_log_dir": bytearray(b"hello")},
            {"db_paths": ({"path": b"x", "target_size": 1},)},
            {"db_paths": [{"path": b"x", "target_size": 1 << 64}]},
            {"db_paths": [{"path": b"x", "target_size": 1, "extra": 1}]},
            {"db_paths": [{"path": "x", "target_size": 1}]},
            {"db_paths": [{"path": b"x"}]},
            {"listeners": [{"obj": 0x3100, "ctrl": 0x4100,
                            "refcount": 1},
                           {"obj": 0x3200, "ctrl": 0x4100,
                            "refcount": 1}]},
            {"listeners": "not-a-list"},
        ]
        for overrides in bad:
            with self.subTest(overrides=overrides):
                with self.assertRaises(ValueError):
                    m.copy_db_options(_src(**overrides))

    def test_heap_id_collision_refused(self):
        original = m._heap_id
        m._heap_id = lambda role, kind, content: m.HEAP_BASE + 0x123
        try:
            with self.assertRaises(ValueError):
                m.copy_db_options(_src(
                    db_log_dir=b"0123456789abcdef",
                    wal_dir=b"fedcba9876543210"))
        finally:
            m._heap_id = original


class FailAndCaseIdentity(unittest.TestCase):
    def test_fail_site_identity(self):
        with self.assertRaises(ValueError):
            m.copy_db_options(_src(), fail_at="bogus")
        with self.assertRaises(ValueError):
            m.copy_db_options(
                _src(db_paths=[{"path": b"x", "target_size": 0}]),
                fail_at="db_paths_copy", fail_index=99)
        with self.assertRaises(ValueError):
            m.copy_db_options(
                _src(db_paths=[{"path": b"x", "target_size": 0}]),
                fail_at="db_paths_copy", fail_index=-1)
        with self.assertRaises(ValueError):
            m.copy_db_options(
                _src(db_paths=[{"path": b"x", "target_size": 0}]),
                fail_at="db_paths_copy", fail_index=True)
        with self.assertRaises(ValueError):
            m.copy_db_options(_src(), fail_at="wal_dir", fail_index=1)

    def test_run_case_identity(self):
        bad = [
            {"group": "fields", "field": "env", "probe": "value",
             "case_n": True},
            {"group": "fields", "field": "env", "probe": "value",
             "case_n": -1},
            {"group": "fields", "field": "env", "probe": "value",
             "case_n": 600},
            {"group": "fields", "field": "bogus", "probe": "value",
             "case_n": 0},
            {"group": "fields", "field": "env", "probe": "bogus",
             "case_n": 0},
            {"group": "fields", "field": "env", "probe": "value",
             "case_n": 0, "extra": 1},
            {"group": "containers", "overrides": {"bogus": 1}},
            {"group": "containers", "overrides": []},
            {"group": "throw", "overrides": {}, "fail_at": "bogus"},
            {"group": "bindings", "caller_site": "0x1234",
             "host_id_hex": "", "env_id": 0},
            {"group": "bindings", "caller_site": "0x5e5cfa6",
             "host_id_hex": "zz", "env_id": 0},
            {"group": "bindings", "caller_site": "0x5e5cfa6",
             "host_id_hex": "abc", "env_id": 0},
            {"group": "bindings", "caller_site": "0x5e5cfa6",
             "host_id_hex": "", "env_id": -1},
            {"group": "bogus"},
            {"case_id": "fields-999", "group": "fields",
             "field": "env", "probe": "value", "case_n": 0,
             "extra": 1},
            "not-a-dict",
        ]
        for inputs in bad:
            with self.subTest(inputs=inputs):
                with self.assertRaises(ValueError):
                    m.run_case(inputs)
        # Ledger spelling: empty host_id_hex is the default host.
        got = m.run_case({"group": "bindings",
                          "caller_site": "0x5e5cfa6",
                          "host_id_hex": "", "env_id": 0})
        self.assertEqual(got["host_id_kind"], "sso")

    def test_jsonable_unjsonable_identity(self):
        cyclic = []
        cyclic.append(cyclic)
        for value in (cyclic, (1, 2), {1, 2}, 1.5, "\ud800"):
            with self.subTest(value=repr(value)[:30]):
                with self.assertRaises(ValueError):
                    m._jsonable(value)
        for value in ({"bytes_hex": "zz"}, {"bytes_hex": 123},
                      {"bytes_hex": "aa", "x": 1},
                      {"bytes_hex": "AA"}, cyclic):
            with self.subTest(value=repr(value)[:30]):
                with self.assertRaises(ValueError):
                    m._unjsonable(value)
        self.assertEqual(m._unjsonable(m._jsonable(
            {"db_log_dir": b"/var/log", "n": 3})),
            {"db_log_dir": b"/var/log", "n": 3})


class TableAndLedgerIdentity(unittest.TestCase):
    def test_tables_validated_whole(self):
        self.assertTrue(m._validate_tables())
        original_callers = m.CALLERS
        try:
            m.CALLERS = original_callers + [original_callers[0]]
            with self.assertRaises(ValueError):
                m.copy_db_options(m.default_fields())
        finally:
            m.CALLERS = original_callers
        original_pads = m.PAD_DESTROYED
        try:
            m.PAD_DESTROYED = dict(original_pads)
            del m.PAD_DESTROYED["wal_dir"]
            with self.assertRaises(ValueError):
                m.copy_db_options(m.default_fields())
        finally:
            m.PAD_DESTROYED = original_pads
        original_index = m.FIELD_BY_NAME
        try:
            m.FIELD_BY_NAME = dict(original_index)
            m.FIELD_BY_NAME["env"] = (0x10, "ptr", 0)
            with self.assertRaises(ValueError):
                m.copy_db_options(m.default_fields())
        finally:
            m.FIELD_BY_NAME = original_index

    @unittest.skipUnless((PACKET / "cases.tsv").is_file(),
                         "committed packet not in this checkout")
    def test_ledger_tamper_refused(self):
        text = (PACKET / "cases.tsv").read_text()
        lines = text.splitlines()
        variants = []
        variants.append("bogus\n" + "\n".join(lines[1:]) + "\n")
        variants.append("\n".join(lines[:-1]) + "\n")  # 2399 rows
        renamed = list(lines)
        renamed[1] = renamed[1].replace("fields-000", "fields-999", 1)
        variants.append("\n".join(renamed) + "\n")
        dup = list(lines)
        cells = dup[1].split("\t")
        cells[2] = '{"case_id": "fields-000", "case_id": "fields-000"}'
        dup[1] = "\t".join(cells)
        variants.append("\n".join(dup) + "\n")
        nan = list(lines)
        cells = nan[1].split("\t")
        cells[3] = '{"value": NaN}'
        nan[1] = "\t".join(cells)
        variants.append("\n".join(nan) + "\n")
        spaced = list(lines)
        cells = spaced[1].split("\t")
        cells[2] = json.dumps(json.loads(cells[2]), sort_keys=True)  # not sort_keys order
        if cells[2] == lines[1].split("\t")[2]:
            cells[2] = cells[2].replace(": ", ":  ", 1)
        spaced[1] = "\t".join(cells)
        variants.append("\n".join(spaced) + "\n")
        for variant in variants:
            with self.subTest(variant=variant[:60]):
                with self.assertRaises(ValueError):
                    m._parse_cases(variant)
        drift = list(lines)
        cells = drift[1].split("\t")
        expected = json.loads(cells[3])
        expected["tampered"] = 1
        cells[3] = json.dumps(expected, sort_keys=True)
        drift[1] = "\t".join(cells)
        with self.assertRaises(ValueError):
            m._parse_cases("\n".join(drift) + "\n", recompute=True)

    @unittest.skipUnless((PACKET / "cases.tsv").is_file(),
                         "committed packet not in this checkout")
    def test_write_cases_renders_before_touching_file(self):
        committed = (PACKET / "cases.tsv").read_bytes()
        rows_by_group = {}
        for line in committed.decode().splitlines()[1:]:
            group, case_id, inputs, expected = line.split("\t")
            rows_by_group.setdefault(group, []).append(
                (group, case_id, json.loads(inputs), json.loads(expected)))
        original_cases, original_gen = m.CASES, m._gen_group
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cases.tsv"
            target.write_bytes(b"sentinel\n")
            m.CASES = target
            m._gen_group = lambda rng, group, n: rows_by_group[group]
            try:
                m.write_cases()
                self.assertEqual(target.read_bytes(), committed)
                target.write_bytes(b"sentinel\n")

                def boom(rng, group, n):
                    raise RuntimeError("generation failed")

                m._gen_group = boom
                with self.assertRaises(RuntimeError):
                    m.write_cases()
                self.assertEqual(target.read_bytes(), b"sentinel\n")
            finally:
                m.CASES, m._gen_group = original_cases, original_gen

    def test_live_helper_identity(self):
        secs = {".text": (0x1000, 0, 0x100), ".data": (0x1080, 0x100, 0x10)}
        with self.assertRaises(ValueError):
            m._va2off(secs, 0x1088)  # in two sections
        with self.assertRaises(ValueError):
            m._va2off({".text": (0x1000, 0, 1 << 70)}, 0x2000)
        with self.assertRaises(ValueError):
            m._va2off(secs, True)
        with self.assertRaises(ValueError):
            m._read_va(b"\0" * 16, {".text": (0x1000, 0, 0x100)},
                       0x1000, 0x100)
        with self.assertRaises(ValueError):
            m._covered([(-5, 10)], 0, 4)
        with self.assertRaises(ValueError):
            m._covered([(0, 1 << 65)], 0, 4)
        self.assertTrue(m._covered([(0, 4)], 0, 4))
        with self.assertRaises(ValueError):
            m.main([123])
        with self.assertRaises(ValueError):
            m._variant_value("env", "u64", 0, 0)


if __name__ == "__main__":
    unittest.main()
