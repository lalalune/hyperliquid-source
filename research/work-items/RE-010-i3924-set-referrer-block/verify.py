#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Interpret the #115 setReferrer wrappers through quota, history and binding writes."""
import argparse
from calendar import isleap
from collections import Counter
from datetime import date, timedelta
from pathlib import Path
from random import Random
import runpy
import struct

HERE = Path(__file__).resolve().parent
g = runpy.run_path(str(HERE.parent / "RE-004-i3913-register-referrer-emulation" / "verify.py"))
x, raw, require = g["x"], g["raw"], g["require"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CORE, SLOT = 0x3C17590, 0x64E50B0
# Direct caller, FDE start, offset of the fee tracker in this context.
COPIES = [(0x2BDC7A4, 0x23853B0, 0x7D8), (0x55FA6A1, 0x532EC80, 0x7D8), (0x55FB771, 0x532EBC0, 0x1348)]
# Caller, FDE start, size, tracker offset, two admission gates, call through SLOT.
OUTER = [(0x2BDB029, 0x2C1B320, 1187, 0x7D8, 0x2C202B0, 0x2C206B0, 0x2C1B715),
         (0x54A426C, 0x5514570, 1993, 0x7D8, 0x5551140, 0x5551540, 0x5514C88),
         (0x54A37FC, 0x552A690, 1993, 0x1348, 0x5551140, 0x5551920, 0x552ADA8)]
USER, OWNER, OLD = g["A"], g["B"], g["C"]
TRACKER, USER_ROW = g["H"] + 0x5000, g["ROW"]
DAY, START, MAX = 86_400_000, 1_735_689_600_000, (1 << 64) - 1
# Fee-user state: 0 absent, 1 empty, 2 linked to OLD, 3 linked to OWNER.
# Index state: 0 unknown, 1 self, 2 owner without profile, 3 owner with profile.


def cases():
    def case(code="KEY", index=3, user=0, period=DAY, bucket=0, remaining=0, quota=0, history=0, ms=START):
        return (code, index, user, period, bucket, remaining, quota, history, ms)

    today = START // DAY
    yield case(index=0)
    yield case(index=1, user=2)
    yield case(index=2)
    yield case(index=2, user=2)
    yield case(period=0)
    yield case(bucket=today)
    yield case(bucket=today, remaining=1, quota=2000)
    yield case()
    yield case("é" * 50, quota=1001)
    yield case("é" * 50 + "x", index=1, user=2)
    yield case("a\x00b", user=1, history=1, bucket=today + 1, quota=MAX)
    yield case("", quota=999, ms=START - 1)
    yield case(period=1000, ms=999)
    yield case(period=1000, ms=1000)
    yield case(period=1000, ms=1999, bucket=1, remaining=MAX, history=1)
    yield case(period=1000, ms=2000, bucket=1)
    yield case(period=1000, ms=START + 999, bucket=START // 1000)
    yield case("x" * 101, index=0)
    rng = Random(CORE)
    for _ in range(96):
        ms = rng.choice([0, 1, 1001, 4_294_967_295, START - 1, START, START + 987, START + DAY * 60])
        period = rng.choice([0, 1, 7, 1000, DAY, MAX])
        bucket = ms // period if period and rng.randrange(2) else rng.getrandbits(64)
        yield case(rng.choice(["", "K", "k", "x" * 100, "Δ" * 51]), rng.choice([0, 1, 2, 3, 3, 3, 3]),
                   rng.choice([0, 0, 1, 2]), period, bucket, rng.choice([0, 1, MAX]),
                   rng.choice([0, 999, 1000, 1001, MAX]), rng.randrange(2), ms)


def packed(ms):
    days, rem = divmod(ms, DAY)
    d = date(1970, 1, 1) + timedelta(days=days)
    first = date(d.year, 1, 1)
    flags = ((first.weekday() - 1) % 7 or 7) | (0 if isleap(d.year) else 8)
    word = d.year << 13 | ((d - first).days + 1) << 4 | flags
    return struct.pack("<III", word, rem // 1000, rem % 1000 * 1_000_000)


def interpret(image, copy, case, tree, patch=None, reject=None):
    code, index, user, period, bucket, remaining, quota, history, ms = case
    refs = [(OWNER, code, remaining, bucket, quota)] if index == 3 else []
    codes = [(code, USER if index == 1 else OWNER)] if index else [(code + "!", OWNER)]
    c = g["case"]("set", 0, USER, code, refs=refs, codes=codes, code_repr="tree" if tree else "deque")
    r = g["Run"](image, c, patch)
    m, mem = r.m, r.mem
    outer = copy in OUTER
    if outer:
        _, start, _, offset, first, second, _ = copy
    else:
        _, start, offset = copy
    ctx = TRACKER - offset
    mem.put_bytes(ctx, bytes(0x4900))
    if reject == "restricted":
        node = r.alloc(256)
        mem.put_bytes(node + 8, USER)
        mem.write(node + 0xE6, 2, 1)
        mem.write(ctx + offset + 0x3A0, 8, node)
    mem.put_bytes(TRACKER, mem.bytes_at(g["TRACKER"], 0x300))
    mem.write(TRACKER + 0x170, 8, period)
    mem.put_bytes(ctx + 0x60, packed(ms))
    head, out = g["H"] + 0x1800, g["OUT"]
    mem.put_bytes(out, bytes(128))
    r.put_string(head, (len(r.code), g["CODE_AT"], len(r.code)))
    mem.put_bytes(USER_ROW, bytes(0xE0))
    if user == 2:
        mem.put_bytes(USER_ROW + 0xC4, b"\x01" + OLD)
    if refs:
        record = r.ref_at[OWNER]
        buf = r.alloc(128)
        # Preallocated compact history, including the overwrite path.
        for k, v in enumerate([4, buf, 3, history]):
            mem.write(record + 24 + 8 * k, 8, v)
        if history:
            mem.put_bytes(buf + 96, USER + packed(86400001))
    frozen = [(at, mem.bytes_at(at, n)) for at, n in [(g["USER_AT"], 20), (head, 24),
              (g["CODE_AT"], len(r.code)), (ctx + 0x60, 12), (TRACKER, 0x190)]]
    mem.statics[SLOT] = image.relative()[SLOT]
    m.real = m.real | {CORE, 0x4556550, 0x455A260, 0x4546480, 0x456D220, 0x3D08DF0}
    # The fee-user table is projected. Validate both forms of the entry
    # descriptor built by the actual caller before returning the row.
    marker = 0x189
    calls = []

    def hash_user(vm):
        require(mem.bytes_at(r.r(x.RDX), 20) == USER, "hash key")
        calls.append("hash")
        vm.regs[x.RAX] = marker

    def probe(vm):
        require(r.r(x.RDI) == TRACKER + 0xC8 and r.r(x.RSI) == marker, "probe arguments")
        key = mem.read(r.r(x.RDX), 8)
        require(mem.bytes_at(key, 20) == USER, "probe key")
        calls.append("probe")
        vm.regs[x.RAX] = int(bool(user))

    def entry(vm):
        arg = r.r(x.RDI)
        require(mem.read(arg + 8, 8) == TRACKER + 0xB0, "user map")
        if user:
            require(r.words(arg, 3) == (0, TRACKER + 0xB0, 1), "occupied")
        else:
            require(mem.read(arg, 8) == TRACKER + 0xC8 and mem.bytes_at(arg + 24, 20) == USER, "vacant")
        calls.append("entry")
        vm.regs[x.RAX] = USER_ROW

    m.calls.update({0x4717440: hash_user, 0x3EE6280: probe, 0x4717C50: entry})
    args = {x.RDI: out, x.RSI: head, x.RDX: g["USER_AT"], x.RCX: ctx}
    if outer:
        gates = []

        def gate(vm, name):
            require(r.r(x.RSI) == ctx and mem.bytes_at(r.r(x.RDX), 20) == USER, "gate inputs")
            gates.append(name)
            ptr = r.r(x.RDI)
            mem.put_bytes(ptr, bytes(112))
            mem.write(ptr, 2, 0x15 if reject == name else 0x1A2)
            vm.regs[x.RAX] = ptr

        m.real |= {0x2A8AB70, 0x24CD450, 0x57F8FF0, 0x2443A40, 0x51E4C80}
        m.calls.update({first: lambda vm: gate(vm, "first"), second: lambda vm: gate(vm, "second")})
        m.run(start, {x.RDI: out, x.RSI: ctx, x.RDX: g["USER_AT"], x.RCX: head})
        expected = {"restricted": [], "first": ["first"]}.get(reject, ["first", "second"])
        require(gates == expected, "gate order")
    else:
        require(m.run(start, args) == out, "wrapper response")
    require(all(mem.bytes_at(at, len(data)) == data for at, data in frozen), "read-only inputs")
    require(calls in ([], ["hash", "probe", "entry"]), "user call order")
    tag = mem.read(out, 1)
    error = mem.read(out + 16, 2) if tag == 15 else 0
    require(tag in (14, 15), "tag")
    if error == 0x158:
        require(mem.read(out + 24, 8) == head, "overlong text")
    after = int(bool(calls or user))
    if mem.read(USER_ROW + 0xC4, 1):
        after = {OLD: 2, OWNER: 3}[mem.bytes_at(USER_ROW + 0xC5, 20)]
    stamp = "-"
    if refs:
        remaining, bucket, kept = r.words(record + 56, 3)
        cap, pointer, front, size = r.words(record + 24, 4)
        require(kept == quota and (cap, pointer) == (4, buf) and size in (0, 1), "owner fields")
        if size:
            at = pointer + front * 32
            require(mem.bytes_at(at, 20) == USER, "history key")
            stamp = ",".join(map(str, struct.unpack("<III", mem.bytes_at(at + 20, 12))))
    return tag, f"{error:x}", int(CORE in m.seen), int(bool(calls)), after, bucket, remaining, stamp


def main(write):
    image = x.load_image(x.BINARY, SHA)
    print("RE-010 #3924 setReferrer #115", SHA)
    require(raw(image, 0x79DD60 + 26, 1) == b"\x03", "known user")
    require(image.relative()[SLOT] == CORE, "relocated core")
    require(image.exact_fde(CORE) == (CORE, 0x3C17FB9), "core FDE")
    for call, start, *_ in COPIES + OUTER:
        require(raw(image, call, 1) == b"\xe8" and call + 5 + int.from_bytes(
            raw(image, call + 1, 4), "little", signed=True) == start, "direct caller")
    for call, start, offset in COPIES:
        require(image.exact_fde(start) == (start, start + 181), "wrapper FDE")
        require(raw(image, start + 73, 2) == b"\xff\x15" and start + 79 + int.from_bytes(
            raw(image, start + 75, 4), "little", signed=True) == SLOT, "indirect call")
        print(f"{call:#x} -> {start:#x}..{start+181:#x} tracker +{offset:#x} -> [{SLOT:#x}] -> {CORE:#x}")
    for caller, start, size, offset, _, _, call in OUTER:
        require(image.exact_fde(start) == (start, start + size), "outer FDE")
        require(raw(image, call, 2) == b"\xff\x15" and call + 6 + int.from_bytes(
            raw(image, call + 2, 4), "little", signed=True) == SLOT, "outer call")
        print(f"{caller:#x} -> {start:#x}..{start+size:#x} tracker +{offset:#x} -> {call:#x} -> [{SLOT:#x}] -> {CORE:#x}")
    rows = ["# text(hex) index user period bucket remaining quota history ms tag error(hex) core entry user_after bucket_after remaining_after history_after"]
    observations = []
    inputs = list(cases())
    for i, case in enumerate(inputs):
        results = [interpret(image, copy, case, tree) for copy in COPIES + OUTER for tree in (False, True)]
        require(len(set(results)) == 1, f"copy/container mismatch {i}")
        observations.append(results[0])
        rows.append("\t".join(map(str, ["x" + case[0].encode().hex(), *case[1:], *results[0]])))
    print(len(inputs), "cases x 6 wrappers x 2 code layouts", sorted(Counter(t[:2] for t in observations).items()))
    for reject, error in [("restricted", "120"), ("first", "15"), ("second", "15")]:
        for copy in OUTER:
            for i in (7, 17):
                got = interpret(image, copy, inputs[i], False, reject=reject)
                require(got == (15, error, 0, 0, 0, 0, 0, "-"), "outer admission bypass")
        print(f"{reject} before valid and overlong codes: 3 copies, 0x{error}, no core or entry")
    controls = [(8, 0x23853D1, 101, 100), (1, 0x3C1776A, 0x84, 0x85), (3, 0x3C17860, 0x85, 0x84),
                (5, 0x3C17A93, 0x75, 0x74), (7, 0x3C17AC0, 0xE8, 0xE9), (7, 0x3C17EF2, 1, 0)]
    for i, va, before, new in controls:
        require(raw(image, va, 1)[0] == before, "control byte")
        got = interpret(image, COPIES[0], inputs[i], False, {va: new})
        require(got != observations[i], "missed mutation")
        print(f"case {i} overlay {va:#x} {before:02x}->{new:02x}", observations[i], "->", got)
    expected = "\n".join(rows) + "\n"
    path = HERE / "results.tsv"
    if write:
        path.write_text(expected)
    require(path.read_text() == expected, "stored rows differ")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
