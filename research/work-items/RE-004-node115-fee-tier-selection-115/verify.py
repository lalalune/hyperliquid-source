#!/usr/bin/env python3
"""RE-004 #3913: verify the node #115 fee tier/window selection packet.

Static only. The script authenticates the pinned ELF, decodes FDE-bounded
windows with Capstone 5.0.7, checks semantic instruction, relocation and data
facts, proves the 0x54c4510 instantiation differs from 0x54c2af0 only by the
recorded displacement classes, recomputes every boundary value asserted by the
Rust tests from constants read out of the binary, and requires each corruption
control to be rejected by the fact checks. reader.py and selection_emu.py then
interpret 0x3c18260 and 0x54c2af0/0x54c4510 with tools/x86_115.py. The binary is
never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
I64_MIN = -(1 << 63)


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Image:
    def __init__(self, data):
        self.data = data
        self.sections = sections(data)
        self.mapped = [s for s in self.sections if s["type"] != 8 and s["address"]]

    def get(self, address, size):
        for s in self.mapped:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                offset = s["offset"] + address - s["address"]
                return self.data[offset:offset + size]
        raise ValueError(f"unmapped {address:#x}")

    def relocations(self):
        result = {}
        for s in self.sections:
            if s["type"] != 4:
                continue
            require(s["size"] % 24 == 0, "RELA size")
            for offset in range(s["offset"], s["offset"] + s["size"], 24):
                where, info, addend = struct.unpack_from("<QQq", self.data, offset)
                if info & 0xFFFFFFFF == 8:
                    result[where] = addend
        return result


class Overlay:
    def __init__(self, image, address, replacement):
        self.image, self.address, self.replacement = image, address, replacement

    def get(self, address, size):
        result = bytearray(self.image.get(address, size))
        for i, value in enumerate(self.replacement):
            relative = self.address + i - address
            if 0 <= relative < size:
                result[relative] = value
        return bytes(result)


def f64(bits):
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def bits_of(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def load_f64(image, address):
    return struct.unpack("<d", image.get(address, 8))[0]


def one_insn(image, decoder, address):
    rows = list(decoder.disasm(image.get(address, 15), address, count=1))
    require(len(rows) == 1, f"decode {address:#x}")
    return rows[0]


def check_facts(image, relocations, packet, decoder):
    for fact in packet["facts"]:
        kind, label = fact["kind"], fact["label"]
        address = int(fact["address"], 16)
        if kind == "relocation":
            require(relocations.get(address) == int(fact["target"], 16), label)
        elif kind == "f64":
            require(image.get(address, 8).hex() == fact["bytes"], label)
        elif kind == "table":
            for i, target in enumerate(fact["targets"]):
                rel = struct.unpack("<i", image.get(address + 4 * i, 4))[0]
                require(address + rel == int(target, 16), label)
        elif kind == "literal":
            text = fact["ascii"].encode("ascii")
            require(image.get(address, len(text)) == text, label)
        elif kind == "location":
            string = relocations.get(address)
            require(string is not None, label)
            length, line, column = struct.unpack("<QII", image.get(address + 8, 16))
            suffix = fact["file_suffix"].encode("ascii")
            require(image.get(string, length).endswith(suffix), label)
            require([line, column] == fact["line_column"], label)
        else:
            row = one_insn(image, decoder, address)
            if kind == "instruction":
                require([row.mnemonic, row.op_str] == fact["text"], label)
            elif kind == "direct":
                require(row.mnemonic == fact["mnemonic"] and len(row.operands) == 1
                        and row.operands[0].type == X86_OP_IMM
                        and row.operands[0].imm == int(fact["target"], 16), label)
            elif kind == "rip":
                mems = [o for o in row.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
                require(row.mnemonic == fact["mnemonic"] and len(mems) == 1
                        and row.address + row.size + mems[0].mem.disp == int(fact["target"], 16), label)
            else:
                raise ValueError("unknown fact kind " + kind)


def check_windows(image, fdes, packet, decoder):
    count = size = 0
    for window in packet["windows"]:
        start, end = int(window["start"], 16), int(window["end"], 16)
        enclosing = [f for f in fdes if f["start"] <= start and end <= f["end"]]
        require(len(enclosing) == 1 and [hex(enclosing[0]["start"]), hex(enclosing[0]["end"])] == window["fde"],
                "enclosing FDE " + window["label"])
        f = enclosing[0]
        # Decode from the FDE start so an interior byte cannot pose as an instruction start.
        decoded = decoder.disasm(image.get(f["start"], f["end"] - f["start"]), f["start"])
        rows = [r for r in decoded if start <= r.address < end]
        require(rows and rows[0].address == start and rows[-1].address + rows[-1].size == end,
                "window boundaries " + window["label"])
        raw = image.get(start, end - start)
        require(hashlib.sha256(raw).hexdigest() == window["sha256"], "window SHA-256 " + window["label"])
        actual = [[hex(r.address), r.bytes.hex(), f"{r.mnemonic} {r.op_str}".strip()] for r in rows]
        require(actual == window["rows"], "window rows " + window["label"])
        count += len(rows)
        size += len(raw)
    return count, size


def check_twin(image, fdes, packet, decoder):
    """0x54c4510 is 0x54c2af0 with fields +0xb70, a moved body, its own table and one callee."""
    twin = packet["twin"]
    spans = []
    for key in ("base_fde", "twin_fde"):
        start, end = (int(v, 16) for v in twin[key])
        require(any(f["start"] == start and f["end"] == end for f in fdes), "twin FDE " + key)
        spans.append((start, end))
    (a0, a1), (b0, b1) = spans
    shift, field = int(twin["code_shift"], 16), int(twin["field_shift"], 16)
    require(b0 - a0 == shift and b1 - b0 == a1 - a0, "twin extent")
    tables = {int(k, 16): int(v, 16) for k, v in twin["table_pairs"].items()}
    calls = {int(k, 16): int(v, 16) for k, v in twin["call_pairs"].items()}
    decoder.detail = True
    xs = list(decoder.disasm(image.get(a0, a1 - a0), a0))
    ys = list(decoder.disasm(image.get(b0, b1 - b0), b0))
    require(len(xs) == len(ys) == twin["instructions"], "twin instruction count")
    counts = {"identical": 0, "branch_target": 0, "field_displacement": 0, "table": 0, "callee": 0}
    for x, y in zip(xs, ys):
        require(x.mnemonic == y.mnemonic and x.size == y.size and y.address - x.address == shift
                and len(x.operands) == len(y.operands), f"twin shape {x.address:#x}")
        changed = False
        for p, q in zip(x.operands, y.operands):
            require(p.type == q.type and p.size == q.size, f"twin operand {x.address:#x}")
            if p.type == X86_OP_REG:
                require(p.reg == q.reg, f"twin register {x.address:#x}")
            elif p.type == X86_OP_IMM:
                if p.imm == q.imm:
                    continue
                changed = True
                if a0 <= p.imm < a1 and q.imm - p.imm == shift:
                    counts["branch_target"] += 1
                else:
                    require(calls.get(p.imm) == q.imm, f"twin immediate {x.address:#x}")
                    counts["callee"] += 1
            else:
                require((p.mem.base, p.mem.index, p.mem.scale, p.mem.segment)
                        == (q.mem.base, q.mem.index, q.mem.scale, q.mem.segment), f"twin memory {x.address:#x}")
                if p.mem.base == X86_REG_RIP:
                    t, u = x.address + x.size + p.mem.disp, y.address + y.size + q.mem.disp
                    if t != u:
                        require(tables.get(t) == u, f"twin RIP target {x.address:#x}")
                        counts["table"] += 1
                        changed = True
                elif p.mem.disp != q.mem.disp:
                    require(q.mem.disp - p.mem.disp == field, f"twin displacement {x.address:#x}")
                    counts["field_displacement"] += 1
                    changed = True
        counts["identical"] += not changed
    require(counts == twin["counts"], f"twin counts {counts}")
    return counts


def check_xrefs(image, fdes, packet, decoder):
    """Complete raw E8/E9 rel32 scan of .text, then keep FDE-aligned instruction starts."""
    expected = packet["xrefs"]
    targets = {int(t, 16) for t in expected}
    text = next(s for s in image.sections if s["name"] == ".text")
    code = image.data[text["offset"]:text["offset"] + text["size"]]
    raw = {t: [] for t in targets}
    for opcode in (b"\xe8", b"\xe9"):
        cursor = code.find(opcode)
        while 0 <= cursor <= len(code) - 5:
            destination = text["address"] + cursor + 5 + struct.unpack_from("<i", code, cursor + 1)[0]
            if destination in raw:
                raw[destination].append(text["address"] + cursor)
            cursor = code.find(opcode, cursor + 1)
    starts = {}
    for target, sites in sorted(raw.items()):
        aligned, unaligned = [], []
        for site in sorted(sites):
            f = [f for f in fdes if f["start"] <= site < f["end"]]
            rows = []
            if len(f) == 1:
                key = f[0]["start"]
                if key not in starts:
                    body = image.get(key, f[0]["end"] - key)
                    starts[key] = {r.address: r for r in decoder.disasm(body, key)}
                rows = [starts[key].get(site)]
            row = rows[0] if rows else None
            if row is not None and row.mnemonic in ("call", "jmp") and row.operands[0].imm == target:
                aligned.append({"site": hex(site), "mnemonic": row.mnemonic,
                                "fde": [hex(f[0]["start"]), hex(f[0]["end"])]})
            else:
                unaligned.append(hex(site))
        record = expected[hex(target)]
        require(aligned == record["aligned"] and unaligned == record["unaligned"], f"xrefs {target:#x}")
    return {t: len(v["aligned"]) for t, v in expected.items()}


# ---- arithmetic derived from constants read out of the binary ------------------------------

def cvttsd2si(value):
    if math.isnan(value) or not (-2.0 ** 63 <= value < 2.0 ** 63):
        return I64_MIN
    return int(value)


def maxsd(a, b):
    return a if a > b else b


def minsd(a, b):
    return a if a < b else b


class Constants:
    def __init__(self, image, packet):
        c = {k: int(v, 16) for k, v in packet["constants"].items()}
        self.one = load_f64(image, c["one"])
        self.half = load_f64(image, c["half"])
        self.bps = load_f64(image, c["bps"])
        self.two63 = load_f64(image, c["two63"])
        self.neg63 = load_f64(image, c["neg63"])
        self.below63 = load_f64(image, c["below63"])
        self.below64 = load_f64(image, c["below64"])
        self.two64 = load_f64(image, c["two64"])
        self.magic_words = struct.unpack("<II", image.get(c["u64_exponents"], 8))
        self.magic_bias = struct.unpack("<dd", image.get(c["u64_bias"], 16))
        movabs = image.get(c["vip_magic"], 10)
        require(movabs[:2] == b"\x48\xb9", "VIP magic movabs")
        self.vip_magic = struct.unpack("<Q", movabs[2:])[0]
        shr = image.get(c["vip_shift"], 4)
        require(shr[:3] == b"\x48\xc1\xea", "VIP shift")
        self.vip_shift = shr[3]

    def u64_to_f64(self, x):
        """punpckldq with 0x451210, subpd 0x450170, then the horizontal addsd."""
        lo_exp, hi_exp = self.magic_words
        lo = f64((lo_exp << 32) | (x & 0xFFFFFFFF)) - self.magic_bias[0]
        hi = f64((hi_exp << 32) | (x >> 32)) - self.magic_bias[1]
        return hi + lo

    def vip_floor(self, cutoff):
        return ((cutoff * self.vip_magic) >> 64) >> self.vip_shift

    def mm_threshold(self, cutoff, exchange):
        """0x54c34a3..0x54c348b."""
        product = cutoff * self.u64_to_f64(exchange)
        if bits_of(product) & 0x7FFFFFFFFFFFFFFF > 0x7FEFFFFFFFFFFFFF:
            x5 = 0.0
        elif 0.0 > product or product > self.two64:
            x5 = minsd(self.two64, maxsd(0.0, product))
        else:
            x5 = product
        r9 = cvttsd2si(x5) & U64
        r10 = U64 if r9 >> 63 else 0
        r11 = ((cvttsd2si(x5 - self.two63) & U64) & r10) | r9
        if x5 < 0.0:
            r11 = 0
        if x5 > self.below64:
            r11 = U64
        return r11

    def quote(self, rate, discount, notional):
        """0x3c15cf4..0x3c15e91 and 0x3c1648b..0x3c16496 without multiplier, trial or builder."""
        require(0 <= notional < 1 << 63, "notional sign")
        m = 0.0
        if 0.0 > rate:
            second = self.one
            first = minsd(m / (m + second), self.half)
            second = second - first
        else:
            first, second = m, maxsd(m, self.one)
        b = second * rate * self.one
        a = first * rate * self.one
        if not (0.0 > a) and not (0.0 > b):
            keep = self.one - discount
            a, b = a * keep, b * keep
        product = (b + a) * float(notional)
        if bits_of(product) & 0x7FFFFFFFFFFFFFFF > 0x7FEFFFFFFFFFFFFF:
            clamped = 0.0
        elif self.neg63 > product or product > self.two63:
            clamped = minsd(self.two63, maxsd(self.neg63, product))
        else:
            clamped = product
        fee = cvttsd2si(clamped)
        if clamped > self.below63:
            fee = (1 << 63) - 1
        debit = fee if fee > 0 else 0
        rebate = (-fee) & U64 if fee <= 0 else 0
        return fee, debit, rebate

    def stake_level(self, staked, supply):
        return self.u64_to_f64(staked) / self.u64_to_f64(supply) * self.bps


def check_model(image, packet):
    k = Constants(image, packet)
    # floor(x * m / 2^(64+s)) == floor(x / 10000) for every u64 x (Granlund-Montgomery bound).
    shift = 64 + k.vip_shift
    error = k.vip_magic * 10_000 - (1 << shift)
    require(0 < error <= 1 << k.vip_shift, "VIP division bound")
    rng = random.Random(3913)
    samples = [0, 1, 9_999, 10_000, 10_001, U64, U64 - 1, 5_000_000_009_999]
    samples += [rng.getrandbits(64) for _ in range(20_000)]
    samples += [q * 10_000 + r for q in (1, 2 ** 40, U64 // 10_000) for r in (0, 9_999) if q * 10_000 + r <= U64]
    require(all(k.vip_floor(x) == x // 10_000 for x in samples), "VIP division samples")
    out = {"vip_division": {"magic": hex(k.vip_magic), "shift": k.vip_shift, "error": error}}

    cases = packet["boundary_cases"]
    for case in cases["vip"]:
        floor = k.vip_floor(case["cutoff"])
        require(floor == case["floor"], "VIP floor " + str(case))
        require((case["total"] >= floor) == case["selected"], "VIP selection " + str(case))
        require((case["total"] * 10_000 >= case["cutoff"]) == case["exact_selected"], "VIP exact " + str(case))
    for case in cases["mm_threshold"]:
        cutoff = f64(int(case["cutoff_bits"], 16))
        require(k.mm_threshold(cutoff, case["exchange"]) == case["threshold"], "MM threshold " + str(case))
    for case in cases["quote"]:
        rate = f64(int(case["rate_bits"], 16))
        discount = f64(int(case["discount_bits"], 16))
        got = k.quote(rate, discount, case["notional"])
        require(list(got) == [case["fee"], case["debit"], case["rebate"]], "quote " + str(case))
    for case in cases["stake_level"]:
        level = k.stake_level(case["staked"], case["supply"])
        require(bits_of(level) == int(case["level_bits"], 16), "stake level " + str(case))
    out["boundary_cases"] = {name: len(rows) for name, rows in cases.items()}
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
    require(capstone.__version__ == "5.0.7", "use recorded Capstone 5.0.7")
    image = Image(data)
    relocations = image.relocations()
    _, fdes, _ = fde_extents(data)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions, size = check_windows(image, fdes, packet, decoder)
    check_facts(image, relocations, packet, decoder)
    twin = check_twin(image, fdes, packet, decoder)
    xrefs = check_xrefs(image, fdes, packet, decoder)
    model = check_model(image, packet)
    sys.path.insert(0, str(HERE))
    import reader  # noqa: E402  (interprets 0x3c18260 with tools/x86_115.py)

    state_reader = reader.check(args.target)
    import selection_emu  # noqa: E402  (interprets 0x54c2af0 and 0x54c4510 with tools/x86_115.py)

    selection = selection_emu.check(args.target)
    rejected = []
    for control in packet["controls"]:
        address = int(control["address"], 16)
        altered_image, altered_relocations = image, relocations
        if control["kind"] == "bytes":
            replacement = bytes.fromhex(control["replacement_hex"])
            require(image.get(address, len(replacement)) != replacement, "control must change input")
            altered_image = Overlay(image, address, replacement)
        elif control["kind"] == "relocation":
            altered_relocations = dict(relocations)
            require(altered_relocations[address] != int(control["target"], 16), "control must change relocation")
            altered_relocations[address] = int(control["target"], 16)
        else:
            raise ValueError("unknown control")
        try:
            check_facts(altered_image, altered_relocations, packet, decoder)
        except ValueError:
            rejected.append(control["label"])
        else:
            raise ValueError("corruption accepted: " + control["label"])
    print(json.dumps({
        "issue": packet["issue"], "target_sha256": PIN,
        "windows": len(packet["windows"]), "window_instructions": instructions, "window_bytes": size,
        "facts": len(packet["facts"]), "direct_xrefs": xrefs, "twin": twin, "model": model,
        "state_reader": state_reader, "selection_emulation": selection,
        "controls_rejected": len(rejected), "controls": rejected,
        "scope": "selected static windows, derived arithmetic and interpreted 0x3c18260, 0x54c2af0 and "
                 "0x54c4510 cases; not runtime or whole-component equivalence",
    }, indent=2))


if __name__ == "__main__":
    main()
