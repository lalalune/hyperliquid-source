import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import unittest
from collections import Counter


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_lu_bintableinit_caller_walk_5sites as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-5sites-walk")
GOOD = ' 63bd8c0:\tf3 0f 1e fa          \tendbr64'


def packet_lines():
    return walk.strict_lines(
        (PACKET / "bintableinit_caller_walk_5sites.objdump.txt")
        .read_text(encoding="utf-8"))


def synthetic_elf(eh=b"", extra_sections=()):
    """Minimal ELF64: null, .eh_frame (va 0x4000), .shstrtab."""
    shstr = b"\x00.eh_frame\x00.shstrtab\x00"
    eh_off = 64
    shstr_off = eh_off + len(eh)
    shoff = (shstr_off + len(shstr) + 7) & ~7
    data = bytearray(shoff + 64 * (3 + len(extra_sections)))
    data[:4] = b"\x7fELF"
    data[4:7] = bytes((2, 1, 1))
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HHH", data, 0x3A, 64, 3 + len(extra_sections), 2)
    data[eh_off:eh_off + len(eh)] = eh
    data[shstr_off:shstr_off + len(shstr)] = shstr
    headers = [
        (0, 0, 0, 0, 0, 0),
        (1, 1, 2, 0x4000, eh_off, len(eh)),
        (11, 3, 0, 0, shstr_off, len(shstr)),
    ] + list(extra_sections)
    for i, (nm, typ, flags, addr, off, size) in enumerate(headers):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64,
                         nm, typ, flags, addr, off, size, 0, 0, 1, 0)
    return bytes(data)


def cie_fde(init=0x5000, rng=0x40):
    # CIE: version 1, aug "zR", code align 1, data align -8, ret reg 16,
    # aug data: R = pcrel|sdata4 (0x1b).  Then one FDE for init..init+rng.
    cie_body = b"\x01zR\x00\x01\x78\x10\x01\x1b"
    cie_body += b"\x00" * (-(8 + len(cie_body)) % 4)
    cie = struct.pack("<II", 4 + len(cie_body), 0) + cie_body
    fde_field_va = 0x4000 + len(cie) + 8
    fde_body = struct.pack("<iI", init - fde_field_va, rng)
    fde = struct.pack("<II", 4 + len(fde_body), len(cie) + 4) + fde_body
    return cie + fde


class IdentityTest(unittest.TestCase):
    def test_check_identity(self):
        before = len(walk.PASSES)
        walk.check("identity positive control", True)
        self.assertEqual(walk.PASSES[-1], "identity positive control")
        self.assertEqual(len(walk.PASSES), before + 1)
        for call in (
                lambda: walk.check(123, True),
                lambda: walk.check("x", "yes"),
                lambda: walk.check("x", 1),
                lambda: walk.check("x", False, 123),
                lambda: walk.check("", True),
                lambda: walk.check(" x ", True)):
            with self.assertRaises(ValueError):
                call()

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 661)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63BD8C0, 0x63BE4C9))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63bd8c4:\t00 00 \n"), [GOOD])
        for bad in (
                " 63bd8c0:\tf3 0f 1e fa\tENDBR64",
                " 63BD8C0:\tf3 0f 1e fa\tendbr64",
                " 63bd8c0:\tzz zz\tendbr64",
                " 63bd8c0:\tf\tendbr64",
                " 63bd8c0x:\tf3\tendbr64",
                " 63bd8c0:\tf3 endbr64",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63bd8b0:\t90\tnop",
                GOOD + "\r",
                " 63bd8c0:\tf3\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63BD8C0)
        self.assertEqual(walk.mnemonic_of(GOOD), "endbr64")
        self.assertEqual(walk.operands_of(GOOD), "")
        lea = (" 63be1d0:\t48 8d 35 29 38 13 00 \tlea    "
               "0x133829(%rip),%rsi        # 6511a00 <__register_atfork@plt>")
        # The comment is annotation, not part of the last operand.
        self.assertEqual(walk.operands_of(lea), "0x133829(%rip),%rsi")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    "-1:\t90\tnop", " 63BD8C0:\tf3\tendbr64"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.addr_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.mnemonic_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.operands_of(bad)

    def test_addr_pair_collect_identity(self):
        self.assertTrue(walk.is_addr(0x63BD8C0))
        self.assertTrue(walk.is_addr("0x63bd8c0"))
        for bad in (True, 1, 0x100000, -5, "0x123", "63bd8c0", " 0x63bd8c0 ",
                    "", None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad):
                self.assertFalse(walk.is_addr(bad))
        self.assertEqual(walk._pair("0x63bd8c0", "0x63be4ce"),
                         (walk.FDE_START, walk.FDE_END))
        self.assertEqual(walk._pair(0x200000, 0x300000),
                         (0x200000, 0x300000))
        for bad in (("0x300000", "0x200000"), ("0x200000", "0x200000"),
                    (True, 0x300000), ("garbage", "0x300000"),
                    (0x200000, None)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._pair(*bad)
        skipped = []
        out = walk.collect_ranges(
            {"exhibits": [{"range": "0x63bd8c0..0x63be4ce"},
                          {"range": "0x63be4ce..0x63bd8c0"}],
             "window": {"start": "0x63bd8c0", "end": "0x63be4ce"},
             "cited_not_claimed": ["0x63d9880..0x63d9a64"],
             "fde": {"start": "0x63bd8c0", "end": "0x63be4ce"}},
            skipped=skipped)
        self.assertEqual(out, [(walk.FDE_START, walk.FDE_END,
                                "/exhibits/range"),
                               (walk.FDE_START, walk.FDE_END, "/window")])
        self.assertEqual(len(skipped), 1)
        # Without a skipped sink a malformed claimed range raises
        # instead of being silently dropped.
        for bad in ({"window": {"start": "garbage", "end": "0x63be4ce"}},
                    {"x": "0x300000..0x200000"},
                    [True, 0x300000]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.collect_ranges(bad)
        cycle = {}
        cycle["self"] = cycle
        for call in (lambda: walk.collect_ranges(cycle),
                     lambda: walk.collect_ranges({}, path=123),
                     lambda: walk.collect_ranges({}, in_window="yes"),
                     lambda: walk.collect_ranges({}, skipped=())):
            with self.assertRaises(ValueError):
                call()

    def test_leb_read_enc_identity(self):
        self.assertEqual(walk.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(walk.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(walk.sleb(b"\x78", 0), (-8, 1))
        self.assertEqual(walk.read_enc(b"\x01\x00\x00\x00", 0, 0x0B), (1, 4))
        self.assertEqual(walk.read_enc(b"\xff\xff\xff\xff", 0, 0x0B), (-1, 4))
        for call in (lambda: walk.uleb(b"\x80", 0),
                     lambda: walk.uleb(b"\x80\x00", 0),
                     lambda: walk.uleb(b"\x01", -1),
                     lambda: walk.uleb(b"\x01", True),
                     lambda: walk.uleb("ab", 0),
                     lambda: walk.uleb(b"\x80" * 10 + b"\x01", 0),
                     lambda: walk.sleb(b"\xff", 0),
                     lambda: walk.sleb(b"\xff" * 12 + b"\x7f", 0),
                     lambda: walk.sleb(b"\xff\x7f", 0),
                     lambda: walk.read_enc(b"\x01", 0, 0x04),
                     lambda: walk.read_enc(b"\x01" * 8, 0, 0x07),
                     lambda: walk.read_enc(b"\x01" * 8, 0, True),
                     lambda: walk.read_enc(b"\x01" * 8, -1, 0x04)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.parse_sections(bytearray(data))  # preserved spelling
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            # (addr, offset, size) shape is preserved.
            self.assertEqual(len(secs[".eh_frame"]), 3)
            for bad in ("x" * 100, b"\x7fELF", b"garbage", b"", None, 42):
                with self.assertRaises(ValueError):
                    walk.parse_sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    walk.parse_sections(bytes(changed))
        secs = walk.parse_sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        # Duplicate section names are not one section.
        dup = synthetic_elf(cie_fde(), extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            walk.parse_sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.parse_sections(data)
            fdes = walk.parse_fdes(data, secs)
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
        eh = cie_fde()
        data = synthetic_elf(eh)
        secs = walk.parse_sections(data)
        self.assertEqual(walk.parse_fdes(data, secs), [(0x5000, 0x5040)])
        data = synthetic_elf(eh + b"\x00" * 8)
        secs = walk.parse_sections(data)
        self.assertEqual(walk.parse_fdes(data, secs), [(0x5000, 0x5040)])
        bad_ehs = [
            eh + b"\x00\x00\x00\x00\x01",          # garbage after terminator
            eh[:-4],                                # truncated FDE
            cie_fde(rng=0),                         # empty FDE range
        ]
        # FDE pointing at an unknown CIE.
        orphan = bytearray(eh)
        cie_len = struct.unpack_from("<I", eh, 0)[0] + 4
        struct.pack_into("<I", orphan, cie_len + 4, 9999)
        bad_ehs.append(bytes(orphan))
        for bad in bad_ehs:
            data = synthetic_elf(bad)
            secs = walk.parse_sections(data)
            with self.assertRaises(ValueError):
                walk.parse_fdes(data, secs)
        for call in (lambda: walk.parse_fdes("x" * 100, {}),
                     lambda: walk.parse_fdes(b"\x00" * 64, None),
                     lambda: walk.parse_fdes(b"\x00" * 64, {}),
                     lambda: walk.parse_fdes(
                         b"\x00" * 64, {".eh_frame": ("x", 0, 16)}),
                     lambda: walk.parse_fdes(
                         b"\x00" * 64, {".eh_frame": (0x4000, 60, 16)}),
                     lambda: walk.parse_fdes(
                         b"\x01" * 64, {".eh_frame": (0x4000, 0, 16)})):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = walk._read_records(raw)
        # Canonical JSON round-trip is the recorded spelling
        # (compact separators, ensure_ascii=False, sorted keys, no
        # trailing newline).
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"), sort_keys=True,
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 5828)
        self.assertEqual(rec["fde"]["start"], "0x63bd8c0")
        self.assertEqual(rec["fde"]["end"], "0x63be4ce")
        self.assertEqual(rec["fde"]["bytes"], 3086)
        self.assertEqual(rec["fde"]["strict"], 661)
        self.assertEqual(rec["fde"]["calls"], 23)
        self.assertEqual(rec["fde"]["rets"], 1)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63bd8c0..0x63be4ce")
        self.assertEqual(rec["packet"],
                         "RE-001-node115-lu-bintableinit-caller-5sites-walk")
        skipped = []
        out = walk.collect_ranges(rec, skipped=skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.FDE_START, walk.FDE_END,
                                "/exhibits/range")])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-5sites-walk/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node115_lu_bintableinit_caller_walk_5sites.py', '../../../tools/node115_lu_bintableinit_caller_walk_5sites.py', 'EVIDENCE.md', 'README.md', 'bintableinit_caller_walk_5sites.hex', 'bintableinit_caller_walk_5sites.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 7)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET / "bintableinit_caller_walk_5sites.hex").read_bytes()
        self.assertEqual(len(hexb), 3086)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":661.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":null}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":661}'), {"a": 661})

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(walk._manifest_entries(good),
                         [("a" * 64, "records.json")])
        sibling = ("a" * 64 + "  ../../../tools/"
                   "node115_lu_bintableinit_caller_walk_5sites.py\n")
        self.assertEqual(len(walk._manifest_entries(sibling)), 1)
        for bad in ("A" * 64 + "  records.json\n",
                    "a" * 64 + "  ../records.json\n",
                    "a" * 64 + "  ../../etc/passwd\n",
                    "a" * 64 + "  ../../../tools/../etc/passwd\n",
                    "a" * 64 + "  *records.json\n",
                    "a" * 64 + "  MANIFEST.sha256\n",
                    good + good,
                    "a" * 64 + " records.json\n",
                    "a" * 64 + "  records.json",
                    ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._manifest_entries(bad)

    def test_packet_census_recompute(self):
        lines = packet_lines()
        calls = [line for line in lines if walk.mnemonic_of(line) == "call"]
        self.assertEqual(len(calls), 23)
        targets = Counter()
        indirect = []
        for line in calls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            if m:
                targets[int(m.group(1), 16)] += 1
            else:
                indirect.append(walk.addr_of(line))
        self.assertEqual(dict(targets),
                         {0x63D9880: 5, 0x63D9700: 5, 0x6363260: 2,
                          0x63BD2E0: 1, 0x63BCD20: 1, 0x63B7240: 1,
                          0x63B73A0: 1, 0x63F0A60: 1, 0x63B7500: 1,
                          0x63BD6C0: 1, 0x63637F0: 1, 0x63EAD50: 1,
                          0x63EB870: 1, 0x63F0D70: 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9880\b", line)],
            walk.EXPECTED_SITES)
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            walk.EXPECTED_MISS)
        self.assertEqual(indirect, [])
        self.assertEqual(
            [walk.addr_of(line) for line in calls if "@plt>" in line],
            [0x63BDA27, 0x63BE258])
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 94)
        # Every recorded jump stays inside the FDE window.
        self.assertEqual(
            [(a, t) for a, t in jumps
             if not walk.FDE_START <= t < walk.FDE_END], [])
        self.assertEqual(len(set(t for _a, t in jumps)), 64)
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "bsr"],
                         [0x63BDE21, 0x63BDF9A])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "ret"], [0x63BDAD2])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "endbr64"],
                         [0x63BD8C0])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "push"],
                         [0x63BD8C4, 0x63BD8CC, 0x63BD8CE,
                          0x63BD8D0, 0x63BD8D5, 0x63BD8D9])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if "%fs:0x28" in l], [0x63BD906, 0x63BDAAF])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "cmpb"],
                         [0x63BDA45, 0x63BDC28])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "lock"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "sete"], [])

    def test_packet_site_blocks_recompute(self):
        lines = packet_lines()
        by_addr = {walk.addr_of(line): line for line in lines}
        index = {walk.addr_of(line): i for i, line in enumerate(lines)}
        # Site blocks: lea 0x20(%rsp) null-context argument blocks for
        # bin_table_init, each entered by exactly one je whose
        # preceding test is rdi (entry) or r15 (walk variants).
        self.assertEqual(
            [walk.operands_of(by_addr[a]) for a in walk.EXPECTED_BLOCKS],
            ["0x20(%rsp),%rbx", "0x20(%rsp),%rbx", "0x20(%rsp),%rbp",
             "0x20(%rsp),%r13", "0x20(%rsp),%rbp"])
        jumps = []
        for line in lines:
            m = re.search(r"\t(j\w+)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), m.group(1),
                              int(m.group(2), 16)))
        for block, je in zip(walk.EXPECTED_BLOCKS, walk.EXPECTED_JE):
            self.assertEqual(
                [(a, k) for a, k, t in jumps if t == block], [(je, "je")])
            test_line = lines[index[je] - 1]
            self.assertEqual(walk.mnemonic_of(test_line), "test")
            self.assertIn(walk.operands_of(test_line),
                          ("%rdi,%rdi", "%r15,%r15"))
        # The instruction after each bin_table_init / lu-miss call
        # jumps to the recorded rejoin.
        for site, rejoin in zip(walk.EXPECTED_SITES, walk.EXPECTED_REJOINS):
            after = lines[index[site] + 1:index[site] + 4]
            self.assertTrue(any(
                walk.mnemonic_of(l) == "jmp"
                and walk.operands_of(l).startswith("%x " % rejoin)
                for l in after))
        for site, rejoin in zip(walk.EXPECTED_MISS,
                                walk.EXPECTED_MISS_REJOINS):
            after = lines[index[site] + 1:index[site] + 4]
            self.assertTrue(any(
                walk.mnemonic_of(l) == "jmp"
                and walk.operands_of(l).startswith("%x " % rejoin)
                for l in after))
        self.assertEqual(
            [walk.addr_of(l) for l in lines if "6511a00" in l],
            [0x63BE1D0, 0x63BE344, 0x63BE431, 0x63BE46A, 0x63BE4A3])
        self.assertEqual(
            [walk.addr_of(l) for l in lines
             if walk.mnemonic_of(l) == "sub"
             and walk.operands_of(l) == "%fs:0x28,%rax"], [0x63BDAAF])

    def test_main_argv_tables_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)


if __name__ == "__main__":
    unittest.main()
