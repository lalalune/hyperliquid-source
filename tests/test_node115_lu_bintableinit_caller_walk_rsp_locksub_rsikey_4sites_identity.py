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

import node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites as walk  # noqa: E402


PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey")
GOOD = ' 63d5940:\t41 57                \tpush   %r15'


def packet_lines():
    return walk.strict_lines(
        (PACKET / "bintableinit_caller_walk_rsp_locksub_rsikey_4sites.objdump.txt")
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
        before = len(walk.checks)
        walk.check("identity positive control", True)
        self.assertEqual(walk.checks[-1],
                         ("identity positive control", True))
        self.assertEqual(len(walk.checks), before + 1)
        walk.check("identity negative control", False, "d")
        self.assertEqual(walk.checks.pop(),
                         ("identity negative control", False))

        class StrSubclass(str):
            pass

        for call in (
                lambda: walk.check(123, True),
                lambda: walk.check("x", "yes"),
                lambda: walk.check("x", 1),
                lambda: walk.check("x", False, 123),
                lambda: walk.check("x", True, 123),
                lambda: walk.check(StrSubclass("x"), True),
                lambda: walk.check("x", True, StrSubclass("d")),
                lambda: walk.check("", True),
                lambda: walk.check(" x ", True)):
            with self.assertRaises(ValueError):
                call()

    def test_strict_lines_packet_and_identity(self):
        lines = packet_lines()
        self.assertEqual(len(lines), 378)
        addrs = [walk.addr_of(line) for line in lines]
        self.assertEqual(addrs, sorted(set(addrs)))
        self.assertEqual((addrs[0], addrs[-1]), (0x63D5940, 0x63D6057))
        self.assertEqual(walk.strict_lines(GOOD), [GOOD])
        # Headers and continuation byte lines are preserved spellings.
        self.assertEqual(walk.strict_lines(
            "Disassembly of section .text:\n" + GOOD
            + "\n 63d5965:\t00 00 \n"), [GOOD])
        for bad in (
                " 63d5940:\t49 89 cf\tMOV %rcx,%r15",
                " 63D5945:\t49 89 cf\tmov %rcx,%r15",
                " 63d5940:\tzz zz\tmov %rcx,%r15",
                " 63d5940:\tf\tmov %rcx,%r15",
                " 63d5940x:\t49\tmov %rcx,%r15",
                " 63d5940:\t49 mov %rcx,%r15",
                GOOD + "\n" + GOOD,
                GOOD + "\n 63d5930:\t90\tnop",
                GOOD + "\r",
                " 63d5940:\t49\t",
                "garbage line"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.strict_lines(bad)
        with self.assertRaises(ValueError):
            walk.strict_lines(GOOD.encode())

    def test_line_fields_identity(self):
        self.assertEqual(walk.addr_of(GOOD), 0x63D5940)
        self.assertEqual(walk.mnemonic_of(GOOD), "push")
        self.assertEqual(walk.operands_of(GOOD), "%r15")
        lea = " 63d5e68:\t48 8d 35 91 bb 13 00 \tlea    0x13bb91(%rip),%rsi        # 6511a00 <__register_atfork@plt+0x11fe70>"
        # The comment is annotation, not part of the last operand.
        self.assertEqual(walk.operands_of(lea), "0x13bb91(%rip),%rsi")
        for bad in ("hello", "", "mov %rax,%rbx", None,
                    "-1:\t90\tnop", " 63D5945:\t49 89 cf\tmov %rcx,%r15"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.addr_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.mnemonic_of(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.operands_of(bad)

    def test_parse_int_range_collect_identity(self):
        self.assertEqual(walk.parse_int("0x63d5940"), walk.START)
        self.assertEqual(walk.parse_int(16), 16)
        for bad in (True, 1.9, -5, "63d5940", " 0x10 ", "+0x10", "0X10",
                    "", None, [], 1 << 70, "0xzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_int(bad)
        self.assertEqual(walk.parse_range("0x63d5940..0x63d605c"),
                         (walk.START, walk.END))
        # Prior-corpus spellings are preserved, annotation validated.
        self.assertEqual(walk.parse_range(" 0x10 .. 0x20 (16 bytes) "),
                         (16, 32))
        self.assertEqual(walk.parse_range([16, "0x20"]), (16, 32))
        for bad in ("0x20..0x10", "0x10..0x10", "0x10..0x20 (15 bytes)",
                    (16, 32), [True, 32], "16..32", "0x10...0x20",
                    None, 123, [16], [16, 32, 48], "garbage"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk.parse_range(bad)
        out, skipped = [], []
        walk.collect_ranges(
            {"exhibits": [{"range": "0x10..0x20"},
                          {"range": "0x20..0x10"}],
             "window": {"start": "0x30", "end": "0x40"},
             "census": {"exhibits": [{"range": "0x50..0x60"}]}},
            out, False, skipped)
        self.assertEqual(out, [(16, 32), (48, 64)])
        self.assertEqual(len(skipped), 1)
        # Without a skipped sink a malformed claimed range raises
        # instead of being silently dropped.
        with self.assertRaises(ValueError):
            walk.collect_ranges(
                {"exhibits": [{"range": "garbage"}]}, [], False)
        cycle = {}
        cycle["self"] = cycle
        for call in (lambda: walk.collect_ranges(cycle, [], False),
                     lambda: walk.collect_ranges({}, (), False),
                     lambda: walk.collect_ranges({}, [], "yes"),
                     lambda: walk.collect_ranges({}, [], False, ())):
            with self.assertRaises(ValueError):
                call()

    def test_prior_metadata_and_claims(self):
        def prior(obj):
            return walk._prior_ranges(json.dumps(obj).encode())

        meta = {"literal": "\x00\x1f", "bound": 1 << 64}
        # Only foreign metadata can have these values.
        for key, value in meta.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                walk._read_records(json.dumps({key: value}).encode())
        self.assertEqual(prior({**meta, "window": {"start": walk.END,
                                                   "end": walk.END + 1}}),
                         [(walk.END, walk.END + 1)])
        counts = {"lsda": 208, "cfi": 504, "range": 32, "cie_initial_cfi": 40}
        claims = {"target": {"start": "0x37bf640", "end": "0x37bf82b"},
                  "rejected_single_bit_changes": counts}
        self.assertEqual(prior({"windows": [claims]}), [(0x37bf640, 0x37bf82b)])
        counts["window"] = {"range": [walk.START, walk.END]}
        self.assertIn((walk.START, walk.END), prior({"windows": [claims]}))
        for bad in ([True, walk.END], [walk.START, 1 << 64], [walk.START, 1.0],
                    "0x10..0x20\r", "0x10..0x20 (17 bytes)", 32):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                prior({**meta, "window": {"range": bad}})
        for bad in (b'{"key":0,"key":1}', b'{"key":NaN}', b'{"key":1e999}',
                    b'{"bad\\u0000key":1}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._prior_ranges(bad)

    def test_leb_identity(self):
        self.assertEqual(walk.uleb(b"\xe5\x8e\x26", 0), (624485, 3))
        self.assertEqual(walk.sleb(b"\x7f", 0), (-1, 1))
        self.assertEqual(walk.sleb(b"\x78", 0), (-8, 1))
        for call in (lambda: walk.uleb(b"\x80", 0),
                     lambda: walk.uleb(b"\x80\x00", 0),
                     lambda: walk.uleb(b"\x01", -1),
                     lambda: walk.uleb(b"\x01", True),
                     lambda: walk.uleb("ab", 0),
                     lambda: walk.uleb(b"\x80" * 10 + b"\x01", 0),
                     lambda: walk.uleb(b"\x81\x80\x80\x00", 0),
                     lambda: walk.sleb(b"\xff", 0),
                     lambda: walk.sleb(b"\xff" * 12 + b"\x7f", 0),
                     lambda: walk.sleb(b"\xff\x7f", 0)):
            with self.assertRaises(ValueError):
                call()

    def test_elf_sections_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.read_sections(bytearray(data))  # preserved spelling
            self.assertIn(".text", secs)
            self.assertIn(".eh_frame", secs)
            # [name offset, addr, offset, size] shape is preserved.
            self.assertEqual(len(secs[".eh_frame"]), 4)
            for bad in ("x" * 100, b"\x7fELF", b"garbage", b"", None, 42):
                with self.assertRaises(ValueError):
                    walk.read_sections(bad)
            for mutate in (
                    lambda b: b.__setitem__(6, 2),
                    lambda b: b.__setitem__(4, 1),
                    lambda b: struct.pack_into("<H", b, 62, 999),
                    lambda b: struct.pack_into("<Q", b, 40, 10)):
                changed = bytearray(data)
                mutate(changed)
                with self.assertRaises(ValueError):
                    walk.read_sections(bytes(changed))
        secs = walk.read_sections(synthetic_elf(cie_fde()))
        self.assertEqual(sorted(secs), ["", ".eh_frame", ".shstrtab"])
        # Duplicate section names are not one section.
        dup = synthetic_elf(cie_fde(), extra_sections=[(1, 1, 2, 0x5000, 64, 0)])
        with self.assertRaises(ValueError):
            walk.read_sections(dup)

    def test_eh_frame_identity(self):
        for path in ("/bin/ls", sys.executable):
            data = Path(path).read_bytes()
            secs = walk.read_sections(data)
            fdes = walk.parse_eh_frame(data, secs[".eh_frame"])
            self.assertTrue(fdes)
            self.assertEqual(fdes, sorted(fdes))
            self.assertTrue(all(lo < hi for lo, hi in fdes))
        eh = cie_fde()
        data = synthetic_elf(eh)
        secs = walk.read_sections(data)
        self.assertEqual(walk.parse_eh_frame(data, secs[".eh_frame"]),
                         [(0x5000, 0x5040)])
        data = synthetic_elf(eh + b"\x00" * 8)
        secs = walk.read_sections(data)
        self.assertEqual(walk.parse_eh_frame(data, secs[".eh_frame"]),
                         [(0x5000, 0x5040)])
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
            secs = walk.read_sections(data)
            with self.assertRaises(ValueError):
                walk.parse_eh_frame(data, secs[".eh_frame"])
        for call in (lambda: walk.parse_eh_frame("x" * 100, [0, 0x4000, 64, 16]),
                     lambda: walk.parse_eh_frame(b"\x00" * 64, ["x", 0, 0, 16]),
                     lambda: walk.parse_eh_frame(b"\x00" * 64, None),
                     lambda: walk.parse_eh_frame(b"\x00" * 64,
                                                 [0, 0x4000, 60, 16])):
            with self.assertRaises(ValueError):
                call()

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = walk._read_records(raw)
        # Canonical JSON round-trip is the recorded spelling
        # (compact separators, ensure_ascii=False, no trailing
        # newline).
        self.assertEqual(
            json.dumps(rec, separators=(",", ":"),
                       ensure_ascii=False).encode(), raw)
        self.assertEqual(len(raw), 4753)
        self.assertEqual(rec["window"]["size"], 1820)
        self.assertEqual(rec["window"]["strict"], 378)
        self.assertEqual(rec["window"]["calls"], 9)
        self.assertEqual(rec["window"]["ret_count"], 0)
        self.assertEqual(rec["exhibits"][0]["bytes"], 1820)
        self.assertEqual(rec["exhibits"][0]["range"],
                         "0x63d5940..0x63d605c")
        self.assertEqual(rec["packet"], 286)
        self.assertIsNone(rec["raw_e8_ranking"][-1]["packet"])
        out, skipped = [], []
        walk.collect_ranges(rec, out, False, skipped)
        self.assertEqual(skipped, [])
        self.assertEqual(out, [(walk.START, walk.END),
                               (walk.START, walk.END)])
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-locksub-rsikey/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py', '../../../tools/node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py', 'EVIDENCE.md', 'README.md', 'bintableinit_caller_walk_rsp_locksub_rsikey_4sites.hex', 'bintableinit_caller_walk_rsp_locksub_rsikey_4sites.objdump.txt', 'records.json'])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = walk._manifest_entries(man)
        self.assertEqual(len(entries), 7)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        hexb = (PACKET / "bintableinit_caller_walk_rsp_locksub_rsikey_4sites.hex").read_bytes()
        self.assertEqual(len(hexb), 1820)

    def test_records_reader_tamper(self):
        for bad in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":378.0}', b'[1,2]', b'{"a":}',
                    b'{"a":true}', b'{"a":"x\x01y"}'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                walk._read_records(bad)
        self.assertEqual(walk._read_records(b'{"a":378}'), {"a": 378})
        # This packet records one null fact (the unclaimed next
        # caller's packet number); null is preserved, bool is not.
        self.assertEqual(walk._read_records(b'{"a":null}'), {"a": None})

    def test_manifest_reader_tamper(self):
        good = "a" * 64 + "  records.json\n"
        self.assertEqual(walk._manifest_entries(good),
                         [("a" * 64, "records.json")])
        sibling = ("a" * 64 + "  ../../../tools/"
                   "node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py\n")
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
        self.assertEqual(len(calls), 9)
        targets = Counter()
        indirect = []
        for line in calls:
            m = re.search(r"\tcall\s+([0-9a-f]+)", line)
            if m:
                targets[int(m.group(1), 16)] += 1
            else:
                indirect.append(walk.addr_of(line))
        self.assertEqual(dict(targets),
                         {0x63D9880: 4, 0x63D9700: 4, 0x63F0D70: 1})
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9880\b", line)],
            [0x63D5A96, 0x63D5AF6, 0x63D5B5E, 0x63D5DE6])
        self.assertEqual(
            [walk.addr_of(line) for line in calls
             if re.search(r"\tcall\s+63d9700\b", line)],
            [0x63D5E81, 0x63D5F19, 0x63D5FA9, 0x63D6052])
        self.assertEqual(indirect, [])
        self.assertEqual(
            [walk.addr_of(line) for line in calls if "@plt>" in line],
            [0x63D602A])
        jumps = []
        for line in lines:
            m = re.search(r"\t(jmp|je|jne|ja|jae|jb|jbe|jge|jl|jle|jg|jo|"
                          r"jno|js|jns|jp|jnp)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), int(m.group(2), 16)))
        self.assertEqual(len(jumps), 62)
        # Exactly the three recorded tail-jump exits leave the window.
        self.assertEqual(
            [(a, t) for a, t in jumps if not walk.START <= t < walk.END],
            [(0x63D5A85, 0x63637F0), (0x63D5C35, 0x63BD6C0),
             (0x63D5C75, 0x6363260)])
        self.assertEqual(len(set(t for _a, t in jumps)), 40)
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "bsr"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "ret"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "endbr64"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "push"],
                         [0x63D5940, 0x63D5942, 0x63D5944,
                          0x63D5946, 0x63D5948, 0x63D5953])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if "%fs:0x28" in l],
                         [0x63D595E, 0x63D5A5F, 0x63D5C06, 0x63D5C48])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "lock"], [0x63D5A17])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "cmpb"], [])
        self.assertEqual([walk.addr_of(l) for l in lines
                          if walk.mnemonic_of(l) == "sete"], [])

    def test_packet_site_blocks_recompute(self):
        lines = packet_lines()
        by_addr = {walk.addr_of(line): line for line in lines}
        # Site blocks: plain-rsp argument blocks for bin_table_init,
        # each entered by exactly one je.
        self.assertEqual(
            [walk.operands_of(by_addr[a]) for a in
             (0x63D5A90, 0x63D5AF0, 0x63D5B58, 0x63D5DE0)],
            ["%rsp,%r12", "%rsp,%r15", "%rsp,%r14", "%rsp,%r15"])
        jumps = []
        for line in lines:
            m = re.search(r"\t(j\w+)\s+([0-9a-f]+)", line)
            if m:
                jumps.append((walk.addr_of(line), m.group(1),
                              int(m.group(2), 16)))
        for block, src in ((0x63D5A90, 0x63D5974), (0x63D5AF0, 0x63D59CE),
                           (0x63D5B58, 0x63D5A26), (0x63D5DE0, 0x63D5BD4)):
            self.assertEqual(
                [(a, k) for a, k, t in jumps if t == block],
                [(src, "je")])
        self.assertEqual(walk.operands_of(by_addr[0x63D5A17]),
                         "sub %r14,0x38(%r8)")
        self.assertEqual(
            [walk.addr_of(l) for l in lines if "6511a00" in l],
            [0x63D5E68, 0x63D5F00, 0x63D5F93, 0x63D6039])
        self.assertEqual(
            [walk.addr_of(l) for l in lines
             if walk.mnemonic_of(l) == "sub"
             and walk.operands_of(l) == "%fs:0x28,%rax"],
            [0x63D5A5F, 0x63D5C06, 0x63D5C48])

    def test_main_argv_tables_identity(self):
        walk._validate_tables()
        self.assertEqual(walk.main(["--bogus"]), 2)
        self.assertEqual(walk.main("x"), 2)


if __name__ == "__main__":
    unittest.main()
