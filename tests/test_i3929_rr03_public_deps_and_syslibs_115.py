from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items/RE-002-i3929-rr03-public-deps-and-syslibs-audit"
NODE_PATH = ROOT / "artifacts/node/115/hl-node"

_SHF_WRITE = 1
_SHF_ALLOC = 2
_SHT_NULL = 0
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_SHT_GNU_VERDEF = 0x6FFFFFFD
_SHT_GNU_VERNEED = 0x6FFFFFFE
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_DT_VERDEF = 0x6FFFFFFC
_DT_VERDEFNUM = 0x6FFFFFFD
_DT_VERNEED = 0x6FFFFFFE
_DT_VERNEEDNUM = 0x6FFFFFFF


def _align(value: int, align: int) -> int:
    return (value + (align - 1)) & ~(align - 1)


def _build_synthetic_elf64(
    *,
    needed=None,
    verneed=None,
    verdef=None,
    include_dynamic=True,
    include_dt_null=True,
    strip_sections=False,
    e_ident=None,
    vn_version=1,
    truncate_vn_next=False,
    truncate_vna_next=False,
    overlap_vn_aux=False,
    bad_needed_offset=False,
    strip_dynstr_nul=False,
    verneednum_override=None,
    truncate_verneed_bytes=0,
    vd_version=1,
    zero_vd_cnt=False,
    truncate_vd_next=False,
    truncate_vda_next=False,
    overlap_vd_aux=False,
    verdefnum_override=None,
    dt_strtab_override=None,
    dt_strsz_override=None,
    needed_offsets_override=None,
    dt_verneed_override=None,
    dt_verdef_override=None,
):
    if needed is None:
        needed = ["libfoo.so.1", "libbar.so.2"]
    if verneed is None:
        verneed = {
            "libfoo.so.1": ["FOO_1.0", "FOO_1.2"],
            "libbar.so.2": ["BAR_2.0"],
        }
    if verdef is None:
        verdef = [
            ("libself.so.1", []),
            ("SELF_1.0", []),
            ("SELF_1.1", ["SELF_1.0"]),
        ]

    dynstr = bytearray(b"\x00")
    str_offsets = {}

    def add_str(text: str) -> int:
        if text not in str_offsets:
            str_offsets[text] = len(dynstr)
            dynstr.extend(text.encode("utf-8") + b"\x00")
        return str_offsets[text]

    for lib in needed:
        add_str(lib)
    for lib, tags in verneed.items():
        add_str(lib)
        for tag in tags:
            add_str(tag)
    for name, parents in verdef:
        add_str(name)
        for parent in parents:
            add_str(parent)

    dynstr_bytes = bytes(dynstr[:-1] if strip_dynstr_nul else dynstr)

    # Build .gnu.version_r (all Elf64_Verneed structs, then Elf64_Vernaux structs)
    vn_items = list(verneed.items())
    vn_header_size = 16 * len(vn_items)
    vn_headers = bytearray()
    vn_aux_blob = bytearray()
    ver_idx = 2
    for idx, (lib, tags) in enumerate(vn_items):
        cur_vn_off = idx * 16
        vn_next = 0 if (idx + 1 == len(vn_items) or truncate_vn_next) else 16
        if tags:
            vn_aux = 4 if (overlap_vn_aux and idx == 0) else (vn_header_size + len(vn_aux_blob) - cur_vn_off)
            for t_idx, tag in enumerate(tags):
                vna_next = 0 if (t_idx + 1 == len(tags) or (truncate_vna_next and idx == 0)) else 16
                vn_aux_blob.extend(struct.pack("<IHHII", 0, 0, ver_idx, str_offsets[tag], vna_next))
                ver_idx += 1
        else:
            vn_aux = 0
        vn_headers.extend(struct.pack("<HHIII", vn_version, len(tags), str_offsets[lib], vn_aux, vn_next))
    verneed_bytes = bytes(vn_headers + vn_aux_blob)
    if truncate_verneed_bytes:
        verneed_bytes = verneed_bytes[:-truncate_verneed_bytes]

    # Build .gnu.version_d
    verdef_blob = bytearray()
    for idx, (name, parents) in enumerate(verdef):
        all_names = [name] + list(parents)
        entry_size = 20 + 8 * len(all_names)
        vd_flags = 1 if idx == 0 else 0
        vd_cnt = 0 if (zero_vd_cnt and idx == 0) else len(all_names)
        vd_aux = 4 if (overlap_vd_aux and idx == 0) else 20
        vd_next = 0 if (idx + 1 == len(verdef) or (truncate_vd_next and idx == 0)) else entry_size
        verdef_blob.extend(struct.pack("<HHHHIII", vd_version, vd_flags, idx + 1, vd_cnt, 0, vd_aux, vd_next))
        for n_idx, nm in enumerate(all_names):
            vda_next = (
                0 if (n_idx + 1 == len(all_names) or (truncate_vda_next and idx == len(verdef) - 1)) else 8
            )
            verdef_blob.extend(struct.pack("<II", str_offsets[nm], vda_next))
    verdef_bytes = bytes(verdef_blob)

    # Layout in file (VA == file offset in single PT_LOAD)
    ehdr_size = 64
    phdr_size = 56
    phnum = 2 if include_dynamic else 1
    cursor = _align(ehdr_size + phdr_size * phnum, 16)

    dynstr_off = cursor
    cursor = _align(dynstr_off + len(dynstr_bytes), 8)

    verneed_off = cursor
    cursor = _align(verneed_off + len(verneed_bytes), 8)

    verdef_off = cursor
    cursor = _align(verdef_off + len(verdef_bytes), 8)

    dyn_entries = []
    if needed_offsets_override is not None:
        for off in needed_offsets_override:
            dyn_entries.append((_DT_NEEDED, off))
    else:
        for lib in needed:
            off = len(dynstr_bytes) + 64 if bad_needed_offset else str_offsets[lib]
            dyn_entries.append((_DT_NEEDED, off))
    dyn_entries.append((_DT_STRTAB, dynstr_off if dt_strtab_override is None else dt_strtab_override))
    dyn_entries.append((_DT_STRSZ, len(dynstr_bytes) if dt_strsz_override is None else dt_strsz_override))
    if vn_items:
        dyn_entries.append((_DT_VERNEED, verneed_off if dt_verneed_override is None else dt_verneed_override))
        dyn_entries.append(
            (_DT_VERNEEDNUM, len(vn_items) if verneednum_override is None else verneednum_override)
        )
    if verdef:
        dyn_entries.append((_DT_VERDEF, verdef_off if dt_verdef_override is None else dt_verdef_override))
        dyn_entries.append(
            (_DT_VERDEFNUM, len(verdef) if verdefnum_override is None else verdefnum_override)
        )
    if include_dt_null:
        dyn_entries.append((_DT_NULL, 0))
    dynamic_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)

    dyn_off = cursor
    if include_dynamic:
        cursor = _align(dyn_off + len(dynamic_bytes), 8)
    alloc_end = cursor

    shstrtab = bytearray(b"\x00")
    sh_name_offs = {}

    def add_shname(name: str) -> int:
        if name not in sh_name_offs:
            sh_name_offs[name] = len(shstrtab)
            shstrtab.extend(name.encode("ascii") + b"\x00")
        return sh_name_offs[name]

    section_defs = [
        ("", _SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        (".dynstr", _SHT_STRTAB, _SHF_ALLOC, dynstr_off, dynstr_off, len(dynstr_bytes), 0, 0, 1, 0),
    ]
    if vn_items:
        section_defs.append(
            (".gnu.version_r", _SHT_GNU_VERNEED, _SHF_ALLOC, verneed_off, verneed_off, len(verneed_bytes), 1, len(vn_items), 4, 0)
        )
    if verdef:
        section_defs.append(
            (".gnu.version_d", _SHT_GNU_VERDEF, _SHF_ALLOC, verdef_off, verdef_off, len(verdef_bytes), 1, len(verdef), 4, 0)
        )
    if include_dynamic:
        section_defs.append(
            (".dynamic", _SHT_DYNAMIC, _SHF_ALLOC | _SHF_WRITE, dyn_off, dyn_off, len(dynamic_bytes), 1, 0, 8, 16)
        )
    shstr_idx = len(section_defs)
    for name, *_rest in section_defs:
        if name:
            add_shname(name)
    add_shname(".shstrtab")
    shstrtab_bytes = bytes(shstrtab)

    shstrtab_off = cursor
    cursor = _align(shstrtab_off + len(shstrtab_bytes), 8)
    section_defs.append((".shstrtab", _SHT_STRTAB, 0, 0, shstrtab_off, len(shstrtab_bytes), 0, 0, 1, 0))

    shoff = 0 if strip_sections else cursor
    shentsize = 0 if strip_sections else 64
    shnum = 0 if strip_sections else len(section_defs)
    shstrndx = 0 if strip_sections else shstr_idx

    total_size = alloc_end if strip_sections else shoff + 64 * len(section_defs)
    buf = bytearray(total_size)

    ident = e_ident if e_ident is not None else (b"\x7fELF\x02\x01\x01" + b"\x00" * 9)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        ident,
        3,
        62,
        1,
        0,
        ehdr_size,
        shoff,
        0,
        ehdr_size,
        phdr_size,
        phnum,
        shentsize,
        shnum,
        shstrndx,
    )

    phdrs = [(_PT_LOAD, 4, 0, 0, 0, alloc_end, alloc_end, 0x1000)]
    if include_dynamic:
        phdrs.append((_PT_DYNAMIC, 6, dyn_off, dyn_off, dyn_off, len(dynamic_bytes), len(dynamic_bytes), 8))
    for idx, ph in enumerate(phdrs):
        struct.pack_into("<IIQQQQQQ", buf, ehdr_size + idx * phdr_size, *ph)

    buf[dynstr_off : dynstr_off + len(dynstr_bytes)] = dynstr_bytes
    if verneed_bytes:
        buf[verneed_off : verneed_off + len(verneed_bytes)] = verneed_bytes
    if verdef_bytes:
        buf[verdef_off : verdef_off + len(verdef_bytes)] = verdef_bytes
    if include_dynamic:
        buf[dyn_off : dyn_off + len(dynamic_bytes)] = dynamic_bytes

    if not strip_sections:
        buf[shstrtab_off : shstrtab_off + len(shstrtab_bytes)] = shstrtab_bytes
        for idx, (name, s_type, flags, addr, off, size, link, info, align, entsize) in enumerate(section_defs):
            name_off = 0 if not name else sh_name_offs[name]
            struct.pack_into(
                "<IIQQQQIIQQ",
                buf,
                shoff + idx * 64,
                name_off,
                s_type,
                flags,
                addr,
                off,
                size,
                link,
                info,
                align,
                entsize,
            )

    return bytes(buf)


class RR03PublicDepsAndSyslibsAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = runpy.run_path(str(WORK / "audit.py"))
        cls.doc = json.loads((WORK / "audit.json").read_text())

    def test_audit_and_negative_controls(self):
        s = self.mod["verify"](self.doc)
        self.assertEqual(s["z_vendor_total"], 131)
        self.assertEqual(s["dt_needed_target_total"], 7)
        self.assertEqual(s["verneed_target_total"], 53)
        self.assertEqual(s["verneed_satisfied_on_ubuntu2404"], 53)
        self.assertEqual(s["hl_node_lock_external_sources"], 0)
        self.assertEqual(s["dt_needed_in_current_hl_node"], 7)
        self.assertEqual(s["dt_needed_missing_from_hl_node"], 0)
        self.assertEqual(s["dynamic_und_symbols_total"], 508)
        self.assertEqual(s["static_native_libraries_total"], 11)
        self.assertEqual(self.mod["self_test"](self.doc), 10)

    def test_manifest_and_honest_open_status(self):
        self.assertEqual(self.doc["rr03_status"], "open")
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rr03-public-deps-and-syslibs-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.json', 'audit.py', 'offline.log'])
        manifest_lines = [
            line.strip() for line in (WORK / "MANIFEST.sha256").read_text().splitlines() if line.strip()
        ]
        entries = {}
        for line in manifest_lines:
            digest, fname = line.split("  ", 1)
            entries[fname] = digest
            self.assertEqual(sha256((WORK / fname).read_bytes()).hexdigest(), digest, fname)
        for fname in ("README.md", "audit.json", "audit.py", "offline.log"):
            self.assertIn(fname, entries)

    def test_pure_python_elf64_parser_matches_audit_and_readelf(self):
        py_needed, py_verneed = self.mod["parse_elf_dynamic_python"](NODE_PATH)
        self.assertEqual([r["soname"] for r in self.doc["dt_needed"]], py_needed)
        for r in self.doc["dt_needed"]:
            self.assertEqual(r["verneed_tags"], py_verneed.get(r["soname"], []))
        self.assertEqual(len(py_needed), 7)
        self.assertEqual(sum(len(v) for v in py_verneed.values()), 53)

        readelf_bin = shutil.which("readelf")
        if readelf_bin is not None:
            re_needed, re_verneed = self.mod["parse_elf_dynamic_readelf"](NODE_PATH, readelf_bin=readelf_bin)
            self.assertEqual(py_needed, re_needed)
            self.assertEqual(py_verneed, re_verneed)
            self.assertEqual(list(py_verneed.keys()), list(re_verneed.keys()))

    def test_works_when_readelf_missing_or_failing(self):
        expected = self.mod["parse_elf_dynamic_python"](NODE_PATH)

        # Explicitly simulate readelf absent from PATH even on Linux or Homebrew binutils hosts.
        with mock.patch.object(shutil, "which", return_value=None):
            self.assertEqual(self.mod["parse_elf_dynamic"](NODE_PATH), expected)
            s = self.mod["verify"](self.doc)
            self.assertEqual(s["dt_needed_target_total"], 7)
            self.assertEqual(s["verneed_target_total"], 53)
            self.assertEqual(self.mod["self_test"](self.doc), 10)

        # Explicitly simulate readelf present on PATH but failing with non-zero exit or OSError.
        failing_proc = subprocess.CompletedProcess(
            args=["/fake/readelf", "-d", "-V", str(NODE_PATH)],
            returncode=1,
            stdout="",
            stderr="readelf: Error: unsupported binary",
        )
        with mock.patch.object(shutil, "which", return_value="/fake/readelf"):
            with mock.patch.object(subprocess, "run", return_value=failing_proc):
                self.assertEqual(self.mod["parse_elf_dynamic"](NODE_PATH), expected)
            with mock.patch.object(subprocess, "run", side_effect=FileNotFoundError("readelf")):
                self.assertEqual(self.mod["parse_elf_dynamic"](NODE_PATH), expected)

            # A clean readelf exit 0 that contradicts the pure-Python ELF64 parser must fail closed.
            tampered_proc = subprocess.CompletedProcess(
                args=["/fake/readelf", "-d", "-V", str(NODE_PATH)],
                returncode=0,
                stdout=(
                    "Dynamic section at offset 0x64dd248 contains 2 entries:\n"
                    " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
                    " 0x0000000000000000 (NULL)               0x0\n"
                ),
                stderr="",
            )
            with mock.patch.object(subprocess, "run", return_value=tampered_proc):
                with self.assertRaises(ValueError):
                    self.mod["parse_elf_dynamic"](NODE_PATH)

        # Subprocess end-to-end check with empty PATH guarantees readelf is absent on any OS.
        env = dict(os.environ)
        env["PATH"] = ""
        proc = subprocess.run(
            [sys.executable, str(WORK / "audit.py"), "--self-test"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("self-test passed: 10/10 negative controls rejected", proc.stdout)

    def test_synthetic_elf64_verneed_verdef_and_stripped_pt_dynamic(self):
        expected_needed = ["libfoo.so.1", "libbar.so.2"]
        expected_verneed = {
            "libfoo.so.1": ["FOO_1.0", "FOO_1.2"],
            "libbar.so.2": ["BAR_2.0"],
        }
        expected_verdef = {"libself.so.1", "SELF_1.0", "SELF_1.1"}

        with tempfile.TemporaryDirectory() as tmp:
            full_path = Path(tmp) / "synthetic.so"
            full_path.write_bytes(_build_synthetic_elf64())
            self.assertEqual(
                self.mod["parse_elf_dynamic_python"](full_path),
                (expected_needed, expected_verneed),
            )
            self.assertEqual(
                self.mod["parse_elf_dynamic"](full_path),
                (expected_needed, expected_verneed),
            )
            self.assertEqual(
                self.mod["parse_elf_defined_versions_python"](full_path),
                expected_verdef,
            )
            self.assertEqual(
                self.mod["parse_elf_defined_versions"](full_path),
                expected_verdef,
            )

            # Verify leading-dash paths work cleanly even when external readelf is invoked.
            dash_path = Path(tmp) / "-leading-dash.so"
            dash_path.write_bytes(full_path.read_bytes())
            self.assertEqual(
                self.mod["parse_elf_dynamic"](dash_path),
                (expected_needed, expected_verneed),
            )
            self.assertEqual(
                self.mod["parse_elf_defined_versions"](dash_path),
                expected_verdef,
            )

            # Verify parse_elf_defined_versions with readelf missing, failing, and tampered.
            with mock.patch.object(shutil, "which", return_value=None):
                self.assertEqual(self.mod["parse_elf_defined_versions"](full_path), expected_verdef)
            failing_v = subprocess.CompletedProcess(
                args=["/fake/readelf", "-V", "--", str(full_path)],
                returncode=1,
                stdout="",
                stderr="readelf: Error: unsupported",
            )
            tampered_v = subprocess.CompletedProcess(
                args=["/fake/readelf", "-V", "--", str(full_path)],
                returncode=0,
                stdout=(
                    "Version definition section '.gnu.version_d' contains 1 entry:\n"
                    "  000000: Rev: 1  Flags: BASE  Index: 1  Cnt: 1  Name: libself.so.1\n"
                ),
                stderr="",
            )
            with mock.patch.object(shutil, "which", return_value="/fake/readelf"):
                with mock.patch.object(subprocess, "run", return_value=failing_v):
                    self.assertEqual(self.mod["parse_elf_defined_versions"](full_path), expected_verdef)
                with mock.patch.object(subprocess, "run", side_effect=FileNotFoundError("readelf")):
                    self.assertEqual(self.mod["parse_elf_defined_versions"](full_path), expected_verdef)
                with mock.patch.object(subprocess, "run", return_value=tampered_v):
                    with self.assertRaises(ValueError):
                        self.mod["parse_elf_defined_versions"](full_path)

            readelf_bin = shutil.which("readelf")
            if readelf_bin is not None:
                self.assertEqual(
                    self.mod["parse_elf_dynamic_readelf"](full_path, readelf_bin=readelf_bin),
                    (expected_needed, expected_verneed),
                )
                self.assertEqual(
                    self.mod["parse_elf_defined_versions_readelf"](full_path, readelf_bin=readelf_bin),
                    expected_verdef,
                )

            stripped_path = Path(tmp) / "synthetic-stripped.so"
            stripped_path.write_bytes(_build_synthetic_elf64(strip_sections=True))
            self.assertEqual(
                self.mod["parse_elf_dynamic_python"](stripped_path),
                (expected_needed, expected_verneed),
            )
            self.assertEqual(
                self.mod["parse_elf_dynamic"](stripped_path),
                (expected_needed, expected_verneed),
            )
            self.assertEqual(
                self.mod["parse_elf_defined_versions_python"](stripped_path),
                expected_verdef,
            )
            self.assertEqual(
                self.mod["parse_elf_defined_versions"](stripped_path),
                expected_verdef,
            )

    def test_pure_python_dynsym_closure_and_static_native_audit_without_readelf(self):
        with mock.patch.object(shutil, "which", return_value=None):
            by_lib_tag, unver = self.mod["parse_elf_dynamic_symbols_python"](NODE_PATH)
        self.assertEqual(sum(len(v) for tags in by_lib_tag.values() for v in tags.values()), 498)
        self.assertEqual(len(unver), 10)
        self.assertEqual(len(by_lib_tag["libssl.so.3"]["OPENSSL_3.0.0"]), 30)
        self.assertEqual(len(by_lib_tag["libcrypto.so.3"]["OPENSSL_3.0.0"]), 28)
        self.assertEqual(sum(len(v) for v in by_lib_tag["libstdc++.so.6"].values()), 165)
        self.assertEqual(len(self.doc["static_native_libraries"]), 11)
        rb = self.doc["rebuilt_hl_node_elf_verification"]
        self.assertTrue(rb["dt_needed_set_equals_target"])
        self.assertTrue(rb["verneed_strict_subset_of_target"])
        self.assertEqual(len(rb["dt_needed"]), 7)

    def test_corrupt_elf_negative_controls(self):
        cases = {
            "truncated_header": b"\x7fELF\x02\x01\x01" + b"\x00" * 10,
            "bad_magic": b"NOT_ELF!" + b"\x00" * 64,
            "elf32_class": _build_synthetic_elf64(e_ident=b"\x7fELF\x01\x01\x01" + b"\x00" * 9),
            "big_endian": _build_synthetic_elf64(e_ident=b"\x7fELF\x02\x02\x01" + b"\x00" * 9),
            "bad_version": _build_synthetic_elf64(e_ident=b"\x7fELF\x02\x01\x02" + b"\x00" * 9),
            "missing_dynamic": _build_synthetic_elf64(include_dynamic=False),
            "missing_dt_null": _build_synthetic_elf64(include_dt_null=False),
            "oob_needed_string": _build_synthetic_elf64(bad_needed_offset=True),
            "unterminated_dynstr": _build_synthetic_elf64(strip_dynstr_nul=True),
            "bad_verneed_version": _build_synthetic_elf64(vn_version=2),
            "truncated_vn_next": _build_synthetic_elf64(truncate_vn_next=True),
            "truncated_vna_next": _build_synthetic_elf64(truncate_vna_next=True),
            "overlapping_vn_aux": _build_synthetic_elf64(overlap_vn_aux=True),
            "verneednum_mismatch": _build_synthetic_elf64(verneednum_override=1),
            "truncated_verneed_section": _build_synthetic_elf64(truncate_verneed_bytes=8),
            "bad_verdef_version": _build_synthetic_elf64(vd_version=2),
            "zero_vd_cnt": _build_synthetic_elf64(zero_vd_cnt=True),
            "truncated_vd_next": _build_synthetic_elf64(truncate_vd_next=True),
            "truncated_vda_next": _build_synthetic_elf64(truncate_vda_next=True),
            "overlapping_vd_aux": _build_synthetic_elf64(overlap_vd_aux=True),
            "verdefnum_mismatch": _build_synthetic_elf64(verdefnum_override=1),
            "stripped_strtab_in_ehdr": _build_synthetic_elf64(
                strip_sections=True,
                verneed={},
                verdef=[],
                dt_strtab_override=0,
                dt_strsz_override=8,
                needed_offsets_override=[1],
            ),
            "stripped_verneed_in_ehdr": _build_synthetic_elf64(
                strip_sections=True,
                verdef=[],
                dt_verneed_override=0,
            ),
            "stripped_verdef_in_ehdr": _build_synthetic_elf64(
                strip_sections=True,
                verneed={},
                dt_verdef_override=0,
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, payload in cases.items():
                bad_path = Path(tmp) / f"{name}.elf"
                bad_path.write_bytes(payload)
                with self.subTest(case=name):
                    with self.assertRaises(ValueError):
                        self.mod["parse_elf_dynamic_python"](bad_path)
                    with self.assertRaises(ValueError):
                        self.mod["parse_elf_dynamic"](bad_path)
                    with mock.patch.object(shutil, "which", return_value=None):
                        with self.assertRaises(ValueError):
                            self.mod["parse_elf_dynamic"](bad_path)

        # Reject invalid paths (including bytes-returning PathLike) and bool-as-int misuse on strict helpers.
        class _BytesPath:
            def __fspath__(self):
                return b"/tmp/not-str-elf"

        for bad_path in ("", None, True, 123, b"/tmp/bytes", _BytesPath()):
            with self.assertRaises(ValueError):
                self.mod["parse_elf_dynamic"](bad_path)
        with self.assertRaises(ValueError):
            self.mod["_read_exact"](io.BytesIO(b"abcd"), True, 1, 4, "bool offset")
        with self.assertRaises(ValueError):
            self.mod["_read_exact"](io.BytesIO(b"abcd"), 0, 1, True, "bool file_size")
        with self.assertRaises(ValueError):
            self.mod["_claim_span"]([], 0, 1, True, "bool limit")
        with self.assertRaises(ValueError):
            self.mod["_parse_elf64_headers"](io.BytesIO(b"\x00" * 64), True)
        with self.assertRaises(ValueError):
            self.mod["_read_cstr"](b"\x00foo\x00", True, "bool offset")
        with self.assertRaises(ValueError):
            self.mod["_parse_verneed_bytes"](b"", b"\x00", False)
        with self.assertRaises(ValueError):
            self.mod["_vaddr_to_file_range"]([], True, 16, 64, "bool vaddr")
        with self.assertRaises(ValueError):
            self.mod["_vaddr_to_file_range"]([], 0, 1, True, "bool file_size")


if __name__ == "__main__":
    unittest.main()
