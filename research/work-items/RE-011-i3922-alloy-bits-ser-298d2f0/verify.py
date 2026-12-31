#!/usr/bin/env python3
"""Offline static verification and clean rebuild for RE-011-i3922-alloy-bits-ser-298d2f0.

Target: Linux x86-64 hl-node #115, read-only static analysis (never executed).

Usage:
  verify.py              Verify recorded bodies.bin, records.json, MANIFEST.sha256 against #115
  verify.py --self-test  Full replay plus 14 corruption/negative controls (alias: --controls)
  verify.py --rebuild    Run two independent clean offline rustc 1.95.0 ThinLTO builds (a & b),
                         require identical bodies equal to bodies.bin, then run replay
  verify.py --write      Rebuild (a & b), write records.json and bodies.bin, then verify
"""
import copy
import glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets  # noqa: E402

ELF = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE2_CENSUS = ROOT / "research/work-items/RE-002-i3929-harness-same-extent-wave2/census.json"
WAVE2_BODIES = ROOT / "research/work-items/RE-002-i3929-harness-same-extent-wave2/bodies.bin"
KINDS = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}

COMMON_BINDINGS = {
    r"^_rjem_sdallocx(\.llvm\.\d+)?$": "0x635de30",
    r"^_Unwind_Resume$": "0x63f0a50",
    r"^_RNvNtCs[0-9A-Za-z]+_4core9panicking16panic_in_cleanup(\.llvm\.\d+)?$": "0x1680cab",
    r"^_RNvNtNtCs[0-9A-Za-z]+_4core9panicking11panic_const24panic_const_add_overflow(\.llvm\.\d+)?$": "0x1681da0",
    r"^_RNvNtNtCs[0-9A-Za-z]+_4core9panicking11panic_const24panic_const_sub_overflow(\.llvm\.\d+)?$": "0x1681e40",
    r"^_ZN9const_hex21decode_to_slice_inner17h[0-9a-f]{16}E$": "0x167a9c0",
    r"^_ZN68_\$LT\$serde_json\.\.read\.\.StrRead\$u20\$as\$u20\$serde_json\.\.read\.\.Read\$GT\$9parse_str17h[0-9a-f]{16}E$": "0x5c56b60",
    r"^_ZN66_\$LT\$serde_json\.\.error\.\.Error\$u20\$as\$u20\$serde_core\.\.de\.\.Error\$GT\$12invalid_type17h[0-9a-f]{16}E$": "0x5c54bd0",
    r"^_RNvMs3_NtCs[0-9A-Za-z]+_10serde_json2deINtB5_12DeserializerNtNtB7_4read7StrReadE10peek_errorCs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x1d75420",
    r"^_RNvMs3_NtCs[0-9A-Za-z]+_10serde_json2deINtB5_12DeserializerNtNtB7_4read7StrReadE13parse_integerCs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x1d76380",
    r"^_RNvMs3_NtCs[0-9A-Za-z]+_10serde_json2deINtB5_12DeserializerNtNtB7_4read7StrReadE7end_seqCs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x1d77cf0",
    r"^_RNvMs3_NtCs[0-9A-Za-z]+_10serde_json2deINtB5_12DeserializerNtNtB7_4read7StrReadE7end_mapCs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x1d77b70",
    r"^_RNvMs3_NtCs[0-9A-Za-z]+_10serde_json2deINtB5_12DeserializerNtNtB7_4read7StrReadE5errorCs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x1d77b20",
    r"^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeNtNtNtCs[0-9A-Za-z]+_3std2io5error5ErrorECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x29eca70",
    r"^_RINvXs6_NtCs[0-9A-Za-z]+_10serde_json5errorNtB6_5ErrorNtNtCs[0-9A-Za-z]+_10serde_core2de5Error6customNtNtCs[0-9A-Za-z]+_9const_hex5error12FromHexErrorECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x2e32040",
    r"^_RINvMs0_NtCs[0-9A-Za-z]+_10serde_json5errorNtB6_5Error12fix_positionNCNvMs3_NtB8_2deINtB1b_12DeserializerNtNtB8_4read7StrReadE12fix_position0ECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x2cf8390",
    r"^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtB4_6result6ResultINtNtNtCs[0-9A-Za-z]+_16alloy_primitives4bits5fixed10FixedBytesKj(14|20)_ENtNtCs[0-9A-Za-z]+_10serde_json5error5ErrorEECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x29e3b10",
}

CASES = [
    {
        "id": "node115-i3929-hse2-298d2f0",
        "start": 0x298D2F0,
        "end": 0x298D9A7,
        "component": "foundation",
        "dependency": "vendored-crates",
        "crate": "alloy_primitives",
        "label": "alloy-primitives 1.6.1 + const-hex 1.14.0/1.14.1 FixedBytes<20>::deserialize<&mut serde_json::Deserializer<StrRead>>",
        "symbol_re": r"^_RINvXs_NtNtCs[0-9A-Za-z]+_16alloy_primitives4bits5serdeINtNtB7_5fixed10FixedBytesKj14_ENtNtCs[0-9A-Za-z]+_10serde_core2de11Deserialize11deserializeQINtNtCs[0-9A-Za-z]+_10serde_json2de12DeserializerNtNtB2p_4read7StrReadEECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$",
        "bindings": {
            r"^_RINvXNvXs_NtNtCs[0-9A-Za-z]+_16alloy_primitives4bits5serdeINtNtBa_5fixed10FixedBytesKpENtNtCs[0-9A-Za-z]+_10serde_core2de11Deserialize11deserializeINtB3_12FixedVisitorKj14_ENtB1o_7Visitor9visit_seqINtNtCs[0-9A-Za-z]+_10serde_json2de9SeqAccessNtNtB3c_4read7StrReadEECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x2694df0",
        },
        "callers": [
            {"component": "evm-rpc", "caller_start": 0x1F2AB10, "caller_end": 0x1F2B1C0, "site": 0x1F2AC96, "insn": "e85526a600"},
            {"component": "evm-rpc", "caller_start": 0x1F2AB10, "caller_end": 0x1F2B1C0, "site": 0x1F2AE55, "insn": "e89624a600"},
            {"component": "assets", "caller_start": 0x1E4AE40, "caller_end": 0x1E4D375, "site": 0x1E4B40B, "insn": "e8e01eb400"},
            {"component": "assets", "caller_start": 0x1E4AE40, "caller_end": 0x1E4D375, "site": 0x1E4B48D, "insn": "e85e1eb400"},
        ],
        "wave2_index": 307,
        "store_swap_offset": 0x242,
        "store_swap_expected_diffs": [0x243, 0x245, 0x247, 0x249],
    },
    {
        "id": "node115-i3929-hse2-298e150",
        "start": 0x298E150,
        "end": 0x298E7FE,
        "component": "foundation",
        "dependency": "vendored-crates",
        "crate": "alloy_primitives",
        "label": "alloy-primitives 1.6.1 + const-hex 1.14.0/1.14.1 FixedBytes<32>::deserialize<&mut serde_json::Deserializer<StrRead>>",
        "symbol_re": r"^_RINvXs_NtNtCs[0-9A-Za-z]+_16alloy_primitives4bits5serdeINtNtB7_5fixed10FixedBytesKj20_ENtNtCs[0-9A-Za-z]+_10serde_core2de11Deserialize11deserializeQINtNtCs[0-9A-Za-z]+_10serde_json2de12DeserializerNtNtB2p_4read7StrReadEECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$",
        "bindings": {
            r"^_RINvXNvXs_NtNtCs[0-9A-Za-z]+_16alloy_primitives4bits5serdeINtNtBa_5fixed10FixedBytesKpENtNtCs[0-9A-Za-z]+_10serde_core2de11Deserialize11deserializeINtB3_12FixedVisitorKj20_ENtB1o_7Visitor9visit_seqINtNtCs[0-9A-Za-z]+_10serde_json2de9SeqAccessNtNtB3c_4read7StrReadEECs[0-9A-Za-z]+_22evm_rpc_alloy_bits_ser(\.llvm\.\d+)?$": "0x26944d0",
        },
        "callers": [
            {"component": "evm-rpc", "caller_start": 0x1E6E3C0, "caller_end": 0x1E6EAD5, "site": 0x1E6E56C, "insn": "e8dffbb100"},
            {"component": "evm-rpc", "caller_start": 0x1E6E3C0, "caller_end": 0x1E6EAD5, "site": 0x1E6E715, "insn": "e836fab100"},
        ],
        "wave2_index": 308,
        "store_swap_offset": 0x251,
        "store_swap_expected_diffs": [0x252, 0x254, 0x256, 0x258],
    },
]

LIB_PATTERNS = [
    re.compile(x)
    for x in (
        r"(?:^|/)(library)()/(.+)$",
        r"(?:^|/)([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[^/]*)/(.+)$",
        r"(?:^|/)z_vendor/([A-Za-z0-9_-]+)()/(.+)$",
    )
]


def need(ok, *what):
    if not ok:
        raise SystemExit("REJECT " + " ".join(map(str, what)))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def uleb(buf, i):
    v = s = 0
    while True:
        v |= (buf[i] & 127) << s
        s += 7
        i += 1
        if buf[i - 1] < 128:
            return v, i


def fde_parts(sec, at):
    n, cie = struct.unpack_from("<II", sec, at)
    c = at + 4 - cie
    aug = sec[c + 9 : sec.index(0, c + 9)].decode()
    ln, i = uleb(sec, at + 16)
    return sec[i + ln : at + 4 + n].rstrip(b"\0"), i, ln, aug


def library_coord(path):
    return next((m.groups() for m in (p.search(path) for p in LIB_PATTERNS) if m), None)


def same_object(built, target):
    if built["kind"] != target["kind"]:
        return False
    if built["kind"] != "location":
        return built == target
    x, y = library_coord(built["file"]), library_coord(target["file"])
    if not x or not y:
        return False
    return (x[0], x[2], built["line"], built["column"]) == (y[0], y[2], target["line"], target["column"])


class Obj:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        off, = struct.unpack_from("<Q", b, 40)
        n, x = struct.unpack_from("<HH", b, 60)
        n = n or struct.unpack_from("<Q", b, off + 32)[0]
        x = x if x != 0xFFFF else struct.unpack_from("<I", b, off + 40)[0]
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", b, off + 64 * i) for i in range(n)]
        self.names = [self.s(self.sh[x][4] + s[0]) for s in self.sh]
        t = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        st = self.sh[self.sh[t][6]][4]
        wide = next((s for s in self.sh if s[1] == 18), None)
        self.syms = []
        for k in range(self.sh[t][5] // 24):
            a, info, _, ndx, val, size = struct.unpack_from("<IBBHQQ", b, self.sh[t][4] + 24 * k)
            if ndx == 0xFFFF and wide:
                ndx, = struct.unpack_from("<I", b, wide[4] + 4 * k)
            self.syms.append((self.s(st + a), info & 15, ndx, val, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from("<QQq", b, s[4] + 24 * k)
                    self.rel.setdefault(s[7], []).append((o, inf & 0xFFFFFFFF, add, self.syms[inf >> 32]))
        self.starts = {(n, v): nm for nm, ty, n, v, z in self.syms if ty == 2 and z}
        self.unwind = {}
        for i, nm in enumerate(self.names):
            if nm == ".eh_frame":
                sec, at = self.data(i), 0
                r = {o: (add, sy) for o, _, add, sy in self.rel.get(i, [])}
                while at < len(sec):
                    ln, cie = struct.unpack_from("<II", sec, at)
                    if ln and cie:
                        add, sy = r[at + 8]
                        prog, a, al, aug = fde_parts(sec, at)
                        ld = None
                        if al:
                            la, ls = r[a]
                            ld = (ls[2], ls[3] + la)
                        self.unwind[sy[2], sy[3] + add] = (prog, ld, aug)
                    at += ln + 4

    def s(self, o):
        return self.b[o : self.b.index(0, o)].decode()

    def data(self, i):
        return b"" if self.sh[i][1] == 8 else self.b[self.sh[i][4] : self.sh[i][4] + self.sh[i][5]]

    def ref(self, sec, at):
        for o, k, add, sy in self.rel.get(sec, []):
            if o == at and k == 1 and 0 < sy[2] < len(self.sh):
                return sy[2], sy[3] + add
        return None

    def text(self, sec, at, n):
        b = self.data(sec)[at : at + n]
        return b.decode("utf-8", "replace") if len(b) == n else None

    def obj_const(self, sec, at, size):
        p, b = self.ref(sec, at), self.data(sec)[at : at + size]
        if p and size in (16, 24) and self.names[p[0]].startswith(".rodata"):
            t = self.text(*p, struct.unpack_from("<Q", b, 8)[0])
            if t is not None and size == 24:
                rel_file = t.rstrip("\0")
                prefix = str(ROOT) + "/"
                if rel_file.startswith(prefix):
                    rel_file = rel_file[len(prefix) :]
                return dict(
                    kind="location",
                    file=rel_file,
                    line=struct.unpack_from("<I", b, 16)[0],
                    column=struct.unpack_from("<I", b, 20)[0],
                )
            if t is not None:
                return dict(kind="text", text=t)
        if size >= 24 and (not p or self.sh[p[0]][2] & 4):
            n, al = struct.unpack_from("<QQ", b, 8)
            if al in (1, 2, 4, 8, 16, 32, 64):
                return dict(kind="vtable", size=n, align=al)
        return None

    def table(self, sec, at, end, fn, val):
        r = {o: (add, sy) for o, k, add, sy in self.rel.get(sec, []) if at <= o < end and k == 2}
        out = []
        for o in range(at, end, 4):
            if o not in r or r[o][1][2] != fn:
                break
            out.append(r[o][1][3] + r[o][0] - (o - at) - val)
        return out or None

    def funcs(self):
        lsda = sorted(l for _, l, _ in self.unwind.values() if l)
        for nm, ty, ndx, val, size in self.syms:
            if ty != 2 or not size or not 0 < ndx < len(self.sh):
                continue
            rel, here = [], [x for x in sorted(self.rel.get(ndx, []), key=lambda x: x[0]) if val <= x[0] < val + size]
            into = {}
            for o, k, add, sy in here:
                if 0 < sy[2] < len(self.sh) and (not sy[0] or sy[1] == 3):
                    into.setdefault(sy[2], set()).add(sy[3] + add + 4)
            for o, k, add, sy in here:
                d = dict(
                    offset=o - val,
                    kind=k,
                    addend=add,
                    symbol=sy[0] or self.starts.get((sy[2], sy[3] + add + 4)) or self.names[sy[2]],
                )
                if (not sy[0] or sy[1] == 3) and k in (2, 4):
                    d["place"] = True
                if 0 < sy[2] < len(self.sh):
                    at = sy[3] + (add + 4 if not sy[0] or sy[1] == 3 else 0)
                    end = self.sh[sy[2]][5]
                    if self.names[sy[2]].startswith(".rodata"):
                        tb = (
                            self.table(sy[2], at, min([x for x in into.get(sy[2], ()) if x > at] + [end]), ndx, val)
                            if k == 2
                            else None
                        )
                        if tb:
                            d["table"] = tb
                        elif not any(at <= x[0] < at + (sy[4] or 1) for x in self.rel.get(sy[2], [])):
                            n = sy[4] or self.sh[sy[2]][9] or end - at
                            d["data"] = self.data(sy[2])[at : at + n].hex()
                    elif self.names[sy[2]].startswith(".data.rel.ro") and (sy[4] or sy[1] == 3) and add in (-4, 0, 4 * (k != 2) - 4):
                        x = self.obj_const(sy[2], at, sy[4] or end - at)
                        if x:
                            d["object"] = x
                rel.append(d)
            prog, ld, aug = self.unwind.get((ndx, val), (b"", None, ""))
            table = b""
            if ld:
                nxt = [x[1] for x in lsda if x[0] == ld[0] and x[1] > ld[1]]
                table = self.data(ld[0])[ld[1] : min(nxt or [self.sh[ld[0]][5]])]
            yield nm, dict(body=self.data(ndx)[val : val + size], rel=rel, cfi=prog, lsda=table, augmentation=aug)


class Node:
    def __init__(self, expected_sha=TARGET_SHA256):
        d = self.d = ELF.read_bytes()
        need(sha(d) == expected_sha, "node digest mismatch")
        ph, sh = struct.unpack_from("<QQ", d, 32)
        pn, = struct.unpack_from("<H", d, 56)
        n, = struct.unpack_from("<H", d, 60)
        P = [struct.unpack_from("<IIQQQQQQ", d, ph + 56 * i) for i in range(pn)]
        self.seg = [(p[3], p[5], p[2]) for p in P if p[0] == 1]
        self.rel = {}
        S = [struct.unpack_from("<IIQQQQIIQQ", d, sh + 64 * i) for i in range(n)]
        for s in S:
            if s[1] == 4:
                y = S[s[6]]
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from("<QQq", d, s[4] + 24 * k)
                    if inf & 0xFFFFFFFF == 8:
                        self.rel[o] = add
                    elif inf >> 32:
                        a, = struct.unpack_from("<I", d, y[4] + 24 * (inf >> 32))
                        z = S[y[6]][4] + a
                        self.rel[o] = d[z : d.index(0, z)].decode()
        self.hdr = next(p[3] for p in P if p[0] == 0x6474E550)
        need(self.read(self.hdr, 4) == b"\x01\x1b\x03\x3b", "eh_frame_hdr encoding")
        cnt, = struct.unpack("<I", self.read(self.hdr + 8, 4))
        t = struct.unpack("<%di" % (2 * cnt), self.read(self.hdr + 12, 8 * cnt))
        self.fde = {self.hdr + a: self.hdr + b for a, b in zip(t[::2], t[1::2])}

    def read(self, a, n):
        for va, fs, off in self.seg:
            if va <= a and a + n <= va + fs:
                return self.d[off + a - va : off + a - va + n]
        need(False, "unmapped", hex(a))

    def obj_const(self, a, want):
        if want["kind"] == "vtable":
            return dict(
                kind="vtable",
                size=struct.unpack("<Q", self.read(a + 8, 8))[0],
                align=struct.unpack("<Q", self.read(a + 16, 8))[0],
            )
        p = self.rel.get(a)
        need(isinstance(p, int), hex(a), "is not a relocated", want["kind"])
        n, line, col = struct.unpack("<QII", self.read(a + 8, 16))
        need(n < 1 << 16, hex(a), "length")
        t = self.read(p, n).decode("utf-8", "replace")
        return dict(kind="location", file=t.rstrip("\0"), line=line, column=col) if want["kind"] == "location" else dict(kind="text", text=t)

    def extent(self, va):
        need(va in self.fde, hex(va), "not an FDE start")
        at = self.fde[va]
        return struct.unpack("<I", self.read(at + 12, 4))[0]

    def func(self, va, lsda_len):
        need(va in self.fde, hex(va), "not an FDE start")
        at = self.fde[va]
        n, cie = struct.unpack("<II", self.read(at, 8))
        base = at + 4 - cie
        sec = self.read(base, at + 4 + n - base)
        pc, size = struct.unpack_from("<iI", sec, at - base + 8)
        need(at + 8 + pc == va, "fde pc mismatch", hex(va))
        prog, a, al, aug = fde_parts(sec, at - base)
        lsda_va = None
        table = b""
        if al:
            v, = struct.unpack_from("<i", sec, a)
            if v:
                lsda_va = base + a + v
                table = self.read(lsda_va, lsda_len)
        frame = dict(fde=at, cie=base, start=va, end=va + size, lsda=lsda_va, augmentation=aug)
        return self.read(va, size), prog, table, frame


def bound_target(case, symbol):
    all_b = {**COMMON_BINDINGS, **case["bindings"]}
    hits = sorted({addr for pat, addr in all_b.items() if re.search(pat, symbol)})
    return hits


def resolve_field(node, va, body, r):
    v, = struct.unpack_from("<i", body, r["offset"])
    d = va + r["offset"] + v - (-4 if r.get("place") else r["addend"])
    if r["kind"] in (9, 41, 42):
        need(d in node.rel, hex(va), "field", r["offset"], "not a relocated GOT slot", hex(d))
        return node.rel[d], d
    return d, None


def verify_callers(node, case):
    checked = []
    for c in case["callers"]:
        va, end, site = c["caller_start"], c["caller_end"], c["site"]
        need(va in node.fde and va + node.extent(va) == end, "caller FDE mismatch", hex(va))
        raw = node.read(site, 5)
        need(raw == bytes.fromhex(c["insn"]), "caller insn mismatch", hex(site))
        need(raw[0] == 0xE8, "not direct call", hex(site))
        rel, = struct.unpack_from("<i", raw, 1)
        need(site + 5 + rel == case["start"], "caller target mismatch", hex(site))
        checked.append(dict(c))
    return checked


def verify_prior(node, case):
    w2 = json.loads(WAVE2_CENSUS.read_text(encoding="utf-8"))
    rec = w2["records"][case["wave2_index"]]
    need(rec["id"] == case["id"], "wave2 id mismatch", rec["id"])
    need((rec["start"], rec["end"]) == (case["start"], case["end"]), "wave2 extent mismatch")
    blob = WAVE2_BODIES.read_bytes()
    prior_body = blob[rec["source_offset"] : rec["source_offset"] + rec["bytes"]]
    need(sha(prior_body) == rec["source_body_sha256"], "wave2 body sha mismatch")
    target = node.read(case["start"], case["end"] - case["start"])
    cmp = bp.compare(prior_body, target, rec["relocations"])
    need(not cmp["relocation_qualified"], "expected prior candidate to be non-reloc-qualified")
    need(cmp["non_relocation_difference_offsets"] == case["store_swap_expected_diffs"], "unexpected prior diffs")
    return dict(
        evidence="research/work-items/RE-002-i3929-harness-same-extent-wave2/census.json",
        record_index=case["wave2_index"],
        source_body_sha256=rec["source_body_sha256"],
        raw_equal_bytes=cmp["raw_equal_bytes"],
        equal_non_relocation_bytes=cmp["equal_non_relocation_bytes"],
        non_relocation_bytes=cmp["non_relocation_bytes"],
        relocation_qualified=cmp["relocation_qualified"],
        non_relocation_difference_offsets=cmp["non_relocation_difference_offsets"],
    )


def compare_case(node, case, fn, symbol_name, built_all=None):
    va, end = case["start"], case["end"]
    body, cfi, lsda, frame = node.func(va, len(fn["lsda"]))
    need(len(body) == end - va, hex(va), "target extent mismatch")
    need(len(fn["body"]) == len(body), hex(va), "source length mismatch", len(fn["body"]), len(body))
    rel = [dict(r) for r in fn["rel"]]
    need(len(rel) == 39, hex(va), "reloc count", len(rel))
    need(all(r["kind"] in KINDS for r in rel), hex(va), "unsupported reloc kind")
    try:
        cmp = bp.compare(fn["body"], body, rel)
    except ValueError as exc:
        need(False, hex(va), exc)
    need(cmp["relocation_qualified"], hex(va), "fixed bytes differ at", [hex(x) for x in cmp["non_relocation_difference_offsets"][:8]])
    need((cfi, frame["augmentation"]) == (fn["cfi"], fn["augmentation"]), hex(va), "CFI mismatch")
    need(lsda == fn["lsda"], hex(va), "LSDA mismatch")

    fields, seen = [], {}
    for r in rel:
        e = {k: r[k] for k in ("offset", "kind", "addend", "symbol", "place") if k in r}
        dest, slot = resolve_field(node, va, body, r)
        t = dest if isinstance(dest, str) else hex(dest)
        e["target"] = t
        if slot is not None:
            e["slot"] = hex(slot)
        if "data" in r:
            c = bytes.fromhex(r["data"])
            need(slot is None and node.read(dest, len(c)) == c, hex(va), "rodata constant mismatch", t)
            e["data"] = r["data"]
        elif "table" in r:
            need(slot is None, hex(va), "jump table through GOT")
            for idx, blk_off in enumerate(r["table"]):
                need(dest + struct.unpack("<i", node.read(dest + 4 * idx, 4))[0] == va + blk_off, hex(va), "jump table entry", idx)
            e["table"] = r["table"]
        elif "object" in r:
            node_obj = node.obj_const(dest, r["object"])
            need(same_object(r["object"], node_obj), hex(va), "object mismatch", t, r["object"], node_obj)
            e["object"] = r["object"]
            if node_obj != r["object"]:
                e["node_object"] = node_obj
        else:
            want = bound_target(case, r["symbol"])
            need(want == [t], hex(va), "symbol binding mismatch", r["symbol"], want, t)
        if "data" not in r and "table" not in r and not r["symbol"].startswith("."):
            key = (r["symbol"], r["addend"] if r["kind"] == 2 and not r.get("place") else 0)
            need(seen.setdefault(key, t) == t, hex(va), "symbol maps to two addresses", r["symbol"])
        fields.append(e)

    frame_out = dict(frame, cfi_hex=fn["cfi"].hex(), lsda_hex=fn["lsda"].hex())
    row = dict(
        id=case["id"],
        start=va,
        end=end,
        bytes=len(body),
        component=case["component"],
        dependency=case["dependency"],
        crate=case["crate"],
        label=case["label"],
        symbol=symbol_name,
        frame=frame_out,
        source_length=len(fn["body"]),
        source_body_sha256=sha(fn["body"]),
        target_body_sha256=sha(body),
        raw_equal_bytes=cmp["raw_equal_bytes"],
        relocation_bytes=cmp["relocation_bytes"],
        non_relocation_bytes=cmp["non_relocation_bytes"],
        equal_non_relocation_bytes=cmp["equal_non_relocation_bytes"],
        raw_equal=cmp["raw_equal"],
        relocation_qualified=cmp["relocation_qualified"],
        non_relocation_difference_offsets=cmp["non_relocation_difference_offsets"],
        cfi_equal=True,
        lsda_equal=True,
        relocations=fields,
        callers=verify_callers(node, case),
        prior=verify_prior(node, case),
    )
    return row


def referent_basis(node, built, symbol, target_str):
    if not target_str.startswith("0x"):
        return "import"
    va = int(target_str, 16)
    if va not in node.fde:
        return "static or table"
    n = node.extent(va)
    outs = []
    for f in built.get(symbol, []):
        if len(f["body"]) != n:
            outs.append(f"different body: {len(f['body'])} bytes built, {n} in node")
            continue
        try:
            cmp = bp.compare(f["body"], node.read(va, n), [dict(r) for r in f["rel"]])
        except (ValueError, struct.error, IndexError):
            continue
        k = len(cmp["non_relocation_difference_offsets"])
        outs.append("equal body" if k == 0 else f"same length, {k} fixed bytes differ")
    if "equal body" in outs:
        return "equal body"
    return outs[0] if outs else "not compiled by this harness"


def run_build(pass_name):
    stage = ROOT / "work/re011-alloy-bits-ser-115/stage" / pass_name
    target = stage / "target"
    res = subprocess.run(["bash", str(HERE / "build.sh"), str(stage), str(target)], capture_output=True, text=True)
    if res.returncode != 0:
        need(False, f"build {pass_name} failed:\n{res.stderr[-4000:]}")
    out, data_map, obj_map = {}, {}, {}
    for p in sorted(glob.glob(str(target / "release/deps/*.rcgu.o"))):
        if p.endswith(".rcgu.o.rcgu.o"):
            continue
        obj = Obj(p)
        for nm, fn in obj.funcs():
            out.setdefault(nm, []).append(fn)
        for nm, _, ndx, val, size in obj.syms:
            if nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith(".rodata"):
                data_map[nm] = obj.data(ndx)[val : val + size].hex()
            elif nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith(".data.rel.ro"):
                obj_map[nm] = obj.obj_const(ndx, val, size)
    for lst in out.values():
        for fn in lst:
            for r in fn["rel"]:
                if r["symbol"] in data_map and r["kind"] == 2 and r["addend"] == -4 and "table" not in r:
                    r.setdefault("data", data_map[r["symbol"]])
                if obj_map.get(r["symbol"]) and r["addend"] == -4:
                    r.setdefault("object", obj_map[r["symbol"]])
    return out


def pick_case(built, case):
    hits = [(nm, fn) for nm, lst in built.items() if re.search(case["symbol_re"], nm) for fn in lst]
    uniq = {fn["body"]: (nm, fn) for nm, fn in hits}
    need(len(uniq) == 1, case["id"], "expected 1 unique compiled body, got", len(uniq))
    return next(iter(uniq.values()))


def build_packet(node, pass_name):
    built = run_build(pass_name)
    records, blob, referents = [], bytearray(), {}
    for case in CASES:
        nm, fn = pick_case(built, case)
        row = compare_case(node, case, fn, nm, built)
        row["source_offset"] = len(blob)
        blob.extend(fn["body"])
        records.append(row)
        for e in row["relocations"]:
            if not ({"data", "table", "object"} & set(e)):
                referents[e["symbol"], e["target"]] = referent_basis(node, built, e["symbol"], e["target"])
    doc = dict(
        target_sha256=TARGET_SHA256,
        toolchain="rustc 1.95.0 (opt-level=3, overflow-checks=true, lto=thin, symbol-mangling-version=v0)",
        crates={
            "alloy-primitives": "1.6.1",
            "const-hex": "1.14.0",
            "const-hex-archive-sha256": "4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c",
            "serde": "1.0.229",
            "serde_json": "1.0.152",
            "tikv-jemallocator": "0.6.0",
        },
        records=records,
        referents=[dict(symbol=s, target=t, basis=b) for (s, t), b in sorted(referents.items())],
    )
    return bytes(blob), doc


def load_recorded():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    blob = (HERE / "bodies.bin").read_bytes()
    need(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    need(len(doc["records"]) == len(CASES), "record count mismatch")
    need(len(blob) == sum(r["bytes"] for r in doc["records"]), "bodies.bin length mismatch")
    fns = []
    for r in doc["records"]:
        body = blob[r["source_offset"] : r["source_offset"] + r["bytes"]]
        need(sha(body) == r["source_body_sha256"], r["id"], "stored body sha mismatch")
        fns.append(
            dict(
                body=body,
                rel=copy.deepcopy(r["relocations"]),
                cfi=bytes.fromhex(r["frame"]["cfi_hex"]),
                lsda=bytes.fromhex(r["frame"]["lsda_hex"]),
                augmentation=r["frame"]["augmentation"],
            )
        )
    return doc, fns


def verify_manifest(manifest_path=None):
    mp = manifest_path or (HERE / "MANIFEST.sha256")
    entries = verify_packets.parse_manifest(mp)
    names = {rel for _, rel in entries}
    for req in ("README.md", "build.sh", "verify.py", "register.py", "records.json", "bodies.bin", "harness/Cargo.toml", "harness/Cargo.lock", "harness/src/main.rs"):
        need(req in names, "manifest missing", req)
    for digest_hex, rel in entries:
        p = HERE / rel
        need(p.is_file(), "manifest file missing", rel)
        need(sha(p.read_bytes()) == digest_hex, "manifest digest mismatch", rel)
    return len(entries)


def verify_replay(node, doc, fns):
    for case, rec, fn in zip(CASES, doc["records"], fns):
        checked = compare_case(node, case, fn, rec["symbol"])
        checked["source_offset"] = rec["source_offset"]
        need(checked == rec, case["id"], "replayed record differs from records.json")


def expect_reject(name, thunk):
    try:
        thunk()
    except (SystemExit, ValueError) as exc:
        print(f"rejected {name}: {exc}")
        return
    raise SystemExit(f"CONTROL ACCEPTED (BUG): {name}")


def run_self_test(node, doc, fns):
    verify_replay(node, doc, fns)
    if (HERE / "MANIFEST.sha256").is_file():
        n_man = verify_manifest()
        print(f"manifest OK ({n_man} files)")

    count = 0
    # 1. Wrong target digest
    expect_reject("target_sha256", lambda: Node(expected_sha="0" * 64))
    count += 1

    # 2 & 3. Single-bit non-relocation opcode flip on each FDE
    for i, case in enumerate(CASES):
        fn = copy.deepcopy(fns[i])
        masked = {k for r in fn["rel"] for k in range(r["offset"], r["offset"] + 4)}
        k = next(j for j in range(len(fn["body"])) if j not in masked)
        fn["body"] = fn["body"][:k] + bytes([fn["body"][k] ^ 1]) + fn["body"][k + 1 :]
        expect_reject(f"opcode_{case['start']:x}", lambda c=case, f=fn, s=doc["records"][i]["symbol"]: compare_case(node, c, f, s))
        count += 1

    # 4 & 5. Swap the 4-byte bb77.i store pair back to const-hex 1.20.0 order (exact 4-byte diff check!)
    for i, case in enumerate(CASES):
        fn = copy.deepcopy(fns[i])
        off = case["store_swap_offset"]
        b = bytearray(fn["body"])
        b[off : off + 4], b[off + 4 : off + 8] = b[off + 4 : off + 8], b[off : off + 4]
        fn["body"] = bytes(b)
        cmp_bad = bp.compare(fn["body"], node.read(case["start"], case["end"] - case["start"]), fn["rel"])
        need(cmp_bad["non_relocation_difference_offsets"] == case["store_swap_expected_diffs"], "store_swap diff offset mismatch")
        expect_reject(f"store_order_{case['start']:x}", lambda c=case, f=fn, s=doc["records"][i]["symbol"]: compare_case(node, c, f, s))
        count += 1

    # 6. Omit one relocation field
    fn = copy.deepcopy(fns[0])
    del fn["rel"][0]
    expect_reject("reloc_omission", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 7. Swap two callee symbol bindings
    fn = copy.deepcopy(fns[0])
    fn["rel"][0]["symbol"], fn["rel"][1]["symbol"] = fn["rel"][1]["symbol"], fn["rel"][0]["symbol"]
    expect_reject("binding_swap", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 8. Truncate extent by 1 byte
    fn = copy.deepcopy(fns[0])
    fn["body"] = fn["body"][:-1]
    expect_reject("extent_shift", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 9. Corrupt CFI unwind program
    fn = copy.deepcopy(fns[0])
    fn["cfi"] = fn["cfi"][:-1] + bytes([fn["cfi"][-1] ^ 1])
    expect_reject("cfi_tamper", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 10. Corrupt LSDA exception table
    fn = copy.deepcopy(fns[0])
    fn["lsda"] = fn["lsda"][:-1] + bytes([fn["lsda"][-1] ^ 1])
    expect_reject("lsda_tamper", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 11. Perturb jump table entry
    fn = copy.deepcopy(fns[0])
    tbl_r = next(r for r in fn["rel"] if "table" in r)
    tbl_r["table"][0] += 1
    expect_reject("jump_table_tamper", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 12. Perturb serde_json panic Location line number (570 -> 571, simulating >=1.0.153)
    fn = copy.deepcopy(fns[0])
    loc_r = next(r for r in fn["rel"] if r.get("object", {}).get("kind") == "location")
    loc_r["object"]["line"] += 1
    expect_reject("panic_location_tamper", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 13. Perturb FixedVisitor vtable metadata
    fn = copy.deepcopy(fns[0])
    vt_r = next(r for r in fn["rel"] if r.get("object", {}).get("kind") == "vtable")
    vt_r["object"]["size"] += 1
    expect_reject("vtable_tamper", lambda f=fn: compare_case(node, CASES[0], f, doc["records"][0]["symbol"]))
    count += 1

    # 14. Corrupt MANIFEST.sha256 digest
    if (HERE / "MANIFEST.sha256").is_file():
        import tempfile
        raw_man = (HERE / "MANIFEST.sha256").read_text(encoding="utf-8")
        bad_hex = ("1" if raw_man[0] == "0" else "0") + raw_man[1:]
        with tempfile.NamedTemporaryFile("w", dir=HERE, suffix=".sha256", delete=False) as tf:
            tf.write(bad_hex)
            tmp_man = Path(tf.name)
        try:
            expect_reject("manifest_tamper", lambda p=tmp_man: verify_manifest(p))
            count += 1
        finally:
            tmp_man.unlink(missing_ok=True)

    total_b = sum(r["bytes"] for r in doc["records"])
    print(f"PASS 2 FDEs, {total_b} B, {count}/{count} controls rejected")


def main():
    args = set(sys.argv[1:])
    node = Node()
    if "--write" in args or "--rebuild" in args:
        blob_a, doc_a = build_packet(node, "a")
        blob_b, doc_b = build_packet(node, "b")
        need(blob_a == blob_b, "independent builds a and b produced different bodies")
        need(doc_a == doc_b, "independent builds a and b produced different records")
        if "--write" in args:
            (HERE / "bodies.bin").write_bytes(blob_a)
            (HERE / "records.json").write_text(json.dumps(doc_a, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            need(blob_a == (HERE / "bodies.bin").read_bytes(), "rebuilt bodies.bin differs from recorded")
            need(doc_a == json.loads((HERE / "records.json").read_text(encoding="utf-8")), "rebuilt records.json differs from recorded")
        print(f"rebuilt 2 independent clean passes (a == b), bodies sha256={sha(blob_a)}")

    doc, fns = load_recorded()
    if "--self-test" in args or "--controls" in args:
        run_self_test(node, doc, fns)
    else:
        verify_replay(node, doc, fns)
        if (HERE / "MANIFEST.sha256").is_file():
            verify_manifest()
        for r in doc["records"]:
            print(
                f"{hex(r['start'])}..{hex(r['end'])} {r['bytes']} B: "
                f"raw={r['raw_equal_bytes']}/{r['bytes']} (prior {r['prior']['raw_equal_bytes']}), "
                f"fixed={r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']} (0 diffs), "
                f"relocs={len(r['relocations'])}, cfi=OK, lsda=OK"
            )
        print(f"VERIFIED 2 FDEs, {sum(r['bytes'] for r in doc['records'])} B, 0 non-relocation diffs")


if __name__ == "__main__":
    main()
