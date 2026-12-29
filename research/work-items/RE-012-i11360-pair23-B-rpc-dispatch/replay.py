#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline comparison of #115 request ingress and typed reply paths, from repo root."""
from collections import Counter
import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import sys

import capstone

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X

FRAME = Path("research/work-items/RE-012-i3911-frame-reader-replay/verify.py")
spec = importlib.util.spec_from_file_location("scripted_frames", ROOT / FRAME)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = X.HEAP_BASE + 0x40000
POLL, DATA, STORE, COUNTER, RING, ROW, ENC, OUT = (
    BASE + n * 0x2000 for n in range(8)
)
STACK = X.STACK_TOP - 0x2000
REL = {
    0x64E7F70: 0x5822490, 0x64E6C38: 0x58225C0, 0x64E7F78: 0x5822700,
    0x64DF480: 0x6355830, 0x64EBFB8: 0x5AAA0C0,
    0x64EBFB0: 0x5A5DBC0, 0x64DF4A0: 0x635DE30,
}


def check(condition, what):
    if not condition:
        raise ValueError(what)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def init(image, patch=None):
    run = F.Run(image, "rpc", {"desc": "rpc", "limit": 1000, "time_header": 1}, patch)
    m = run.m
    m.run_state = run
    m.real = (m.real - {0x5AA9050}) | frozenset({
        0x58606F0, 0x4E465A0, 0x5AAC7C0,
        0x5AB4390, 0x58616B0, 0x4E47F90, 0x5822F70, 0x5AAAC40, 0x5AAA810,
        0x58220E0, 0x5822B90, 0x5AB6CE0, 0x5AB5BE0, 0x5A59590, 0x5A47700, 0x5A47A00,
        0x5861830, 0x4E481B0, 0x58241F0, 0x5AAA740, 0x5AAAB70,
        0x5860970, 0x4E4A1E0, 0x5AAC6A0, 0x5821150, 0x5821250, 0x5AB5B50,
        0x5822490, 0x58225C0, 0x5822700, 0x5A5DBC0,
        0x5821F30, 0x5822910,
    })
    for slot, expected in REL.items():
        check(image.relative()[slot] == expected, f"unexpected relocation at {slot:x}")
    for slot in [*REL, 0x64E0990, 0x64E1940]:
        m.memory.statics[slot] = image.relative()[slot]
    m.memory.statics[0x64F01D8] = 0  # disabled timing report
    m.saved = bytes(m.memory.heap[:0x20000])
    return m


def request_label(mem, addr):
    tag = mem.read(addr, 8)
    check(tag in (0, 1, 2), "invalid logical tag")
    if tag:
        return f"v{tag}"
    return f"v0:{mem.read(addr+8, 8)}:{mem.read(addr+16, 8)}"


def decode_label(mem, addr):
    tag = mem.read(addr, 1)
    if tag == 18:
        return request_label(mem, addr + 8)
    if tag == 0:
        return f"e0:{mem.read(addr+8, 8)}"
    if tag == 2:
        return "e2"
    if tag == 3:
        return f"e3:{mem.read(addr+1, 1)}:{mem.read(addr+2, 1)}"
    if tag == 5:
        return f"e5:{mem.read(addr+4, 4)}"
    raise ValueError(f"unhandled decode result {tag}")


def ingress(m, wire, ip="127.0.0.1", policy="empty"):
    """Start at initialization of the child's 1,000-byte cap, provide scripted socket reads."""
    run = m.run_state
    run.cursor = F.BUMP
    run.events = [("d", wire)]
    m.xmm = [X.POISON | X.POISON << 64] * 16
    m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
    run.errors.clear()
    run.reads.clear()
    run.alerts.clear()
    run.frees.clear()
    run.allocs.clear()
    run.observer.clear()
    run.clock = 0
    key = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
    mem = m.memory
    mem.reset(0x55000)
    mem.heap[:0x20000] = m.saved
    mem.write(STACK + 0x40, 8, F.CX)
    mem.write(POLL + 0xE14, 4, key)
    mem.write(POLL + 0xD28, 8, STORE)
    mem.write(POLL + 0xD40, 8, COUNTER)
    mem.write(COUNTER + 0x10, 1, 0)
    mem.write(COUNTER + 0x170, 8, 60000)
    mem.write(COUNTER + 0x178, 8, 0)
    mem.write(STORE + 0x10, 1, 0)
    mem.put_bytes(STORE + 0x18, bytes(range(48)))
    # One ring entry at key 42 with first parent round 40, or an empty ring.
    mem.put_bytes(STORE + 0x48, struct.pack("<4Q", 1, RING, 0, int(policy == "ring")))
    mem.put_bytes(RING, struct.pack("<3Q", 42, ROW, 0))
    mem.write(ROW + 0x28, 8, (1 << 63) + 1)
    mem.write(ROW + 0x60, 8, 40)
    events = []
    sent = bytearray()
    server_stream = POLL + 0xD48
    mem.write(server_stream + 0x60, 8, F.TRAFFIC)
    mem.write(server_stream + 0x78, 8, F.TRAFFIC)
    mem.write(server_stream + 0x90, 4, 4002)
    mem.write(F.STREAM + 0x78, 8, F.TRAFFIC)
    mem.write(F.STREAM + 0x90, 4, 4002)
    m.regs = [X.POISON] * 16
    m.regs[X.RSP] = STACK
    m.regs[X.RBX] = POLL
    m.regs[X.R14] = server_stream
    m.regs[X.RAX] = F.DESC
    m.regs[X.RCX] = 3

    def accept_write(q):
        ptr, n = q.regs[X.RDX], q.regs[X.RCX]
        check(0 < n <= 64, "offered frame size")
        sent.extend(mem.bytes_at(ptr, n))
        q.keep_rdx = True
        q.regs[X.RAX], q.regs[X.RDX] = 0, n

    def allocate(q):
        n = q.regs[X.RDI]
        check(0 < n <= 64, "allocation size")
        q.regs[X.RAX] = run.alloc(n, zero=False)

    def display(q):
        check(q.regs[X.RDI] == POLL + 0x11B8, "diagnostic value")
        q.regs[X.RAX] = 0

    def release(q):
        if q.regs[X.RSP] != STACK or q.regs[X.RBX] != POLL:
            return run.free(q)
        check((q.regs[X.RDI], q.regs[X.RSI], q.regs[X.RDX]) == (ptr_data, cap, 0), "release")
        events.append("free")
        mem.put_bytes(ptr_data, bytes([0xCC] * len(payload)))

    def report(q):
        events.append("decode-error")
        q.regs[X.RAX] = BASE + 0x1D00

    def member(q):
        check(q.regs[X.RSI] == key, "peer key")
        events.append("member")
        q.regs[X.RAX] = int(policy == "member")

    def utc(q):
        mem.put_bytes(q.regs[X.RDI], struct.pack("<III", (2000 << 13) + 16, 0, 0))

    def period(q):
        check(q.regs[X.RSI] == COUNTER + 0x18, "counter object")
        events.append("period")

    def quota(q):
        check(q.regs[X.RDI] == COUNTER + 0x18 and q.regs[X.RCX] == 10000, "block ceiling")
        check(mem.read(q.regs[X.RSI], 1) == 0 and mem.read(q.regs[X.RSI]+1, 4) == key, "IPv4")
        events.append(f"charge-{q.regs[X.RDX]}")
        q.regs[X.RAX] = int(policy == "limited")

    def no_context(q):
        # Model the non-blocking fallback when there is no runtime context.
        q.regs[X.RAX] = 0

    m.calls.update({0x5AA9050: report, 0x5CDFC90: accept_write, 0x5AA5EC0: no_context,
               0x4FAC7E0: member, 0x5617370: period, 0x59DB3A0: quota})
    m.slots.update({REL[0x64DF4A0]: release, mem.statics[0x64E0990]: utc,
                    REL[0x64DF480]: allocate, REL[0x64EBFB8]: display})
    pc = 0x5A60F4D
    dispatch = None
    for _ in range(12000):
        if pc == 0x5A6153F and dispatch == "v2":
            break
        if pc in (0x5A6132B, 0x5A610D0, 0x5A5DBE9, 0x5A5E1A7):
            break
        if pc == 0x5AB6CE0:
            check(mem.read(m.regs[X.RDI] + 0x10, 8) == server_stream, "response stream")
        if pc == 0x5AB4390:
            check(mem.read(m.regs[X.RSI], 8) == server_stream, "request stream")
            check(m.regs[X.RDI] == STACK + 0xF0 and m.regs[X.RSI] == POLL + 0xE50, "reader")
            check(mem.read(POLL + 0xE70, 8) == 1000, "frame limit")
        if pc == 0x5A6125A:
            cap, ptr_data, n = struct.unpack("<3Q", mem.bytes_at(STACK + 0xF0, 24))
            if cap == F.NICHE:
                events.append("frame-error")
            else:
                check(n <= cap <= 1000, "read result")
                payload = mem.bytes_at(ptr_data, n) if n else b""
                events.append("body")
        if pc == 0x5860970:
            check(m.regs[X.R8] == 0 and m.regs[X.RCX] == 1000, "selector and budget")
        if pc == 0x5AAC6A0:
            state = m.regs[X.RSI]
            check(mem.bytes_at(state, 40) == struct.pack("<5Q", 1, 1000, ptr_data, len(payload), 0),
                  "input reader state")
        if pc == 0x4E4A2C2:
            ptr, left, charged = struct.unpack("<3Q", mem.bytes_at(state + 16, 24))
            consumed = ptr - ptr_data
            check(0 <= consumed <= len(payload) and consumed + left == len(payload), "cursor")
        if pc == 0x58609C1 and mem.read(m.regs[X.RSP] + 0x48, 1) == 18:
            check(mem.read(m.regs[X.RSP] + 0x70, 8) == consumed, "inner length")
        if pc == 0x5A61473:
            label = decode_label(mem, STACK + 0x6D0)
        if pc == 0x5A5DBC0:
            check(mem.read(POLL + 0x1099, 1) == 1, "reader completion before dispatch")
            check(m.regs[X.RDI] == POLL + 0x11A8 and m.regs[X.RSI] == POLL + 0xD28 and
                  m.regs[X.RDX] == key, "handler ABI")
            dispatch = request_label(mem, m.regs[X.RCX])
            events.append("dispatch")
        insn = m.cache.get(pc)
        if insn is None:
            insn = m.cache[pc] = X.decode(m.read_code, pc)
        m.seen.add(pc)
        pc = m.step(insn)
    else:
        raise ValueError("ingress trace exceeded step budget")

    if pc != 0x5A610D0:
        check(mem.read(POLL + 0x1099, 1) == 1, "reader completion")
    if cap == F.NICHE:
        check(pc == 0x5A6132B and events == ["frame-error"], "frame error was dispatched")
        return ("-", "-", "frame-error", "-", ",".join(events), "-", ",".join(map(str, run.reads)), "-")
    check(not run.events, "script has unread input")
    check(events.count("free") == int(bool(cap)), "release count")
    check(dispatch == (label if label.startswith("v") else None), "decoder/dispatch")
    req = reply = limit = "-"
    if dispatch is not None:
        # Separately project the client request from the same logical request fields.
        client = BASE + 0x16000
        mem.put_bytes(client, bytes(0x1000))
        mem.write(STACK + 0x10, 8, F.CX)
        m.regs[X.RSP] = STACK
        m.regs[X.RBX] = client
        m.regs[X.R12] = client + 0x980
        mem.copy(client + 0x980, F.STREAM, 0x98)
        mem.write(client + 0x958, 8, POLL + 0xDE0)
        server_bytes = bytes(sent)
        sent.clear()
        if server_bytes:
            run.events = [("d", server_bytes)]
        cursor = 0x5A6B452
        for _ in range(12000):
            if cursor == 0x5A6B685:
                limit = str(m.regs[X.R15])
                if not server_bytes:
                    break
            if cursor == 0x5AB4390:
                check(mem.read(m.regs[X.RSI], 8) == client + 0x980, "client response stream")
            if cursor == 0x5AB6CE0:
                check(mem.read(m.regs[X.RDI] + 0x10, 8) == client + 0x980, "client request stream")
            if cursor == 0x58606F0:
                check(m.regs[X.RCX] == int(limit), "client response budget")
                check(m.regs[X.R8] == int(int(limit) >= 100_000_000), "client selector")
            if cursor == 0x5A6B8BA:
                check(not run.events, "unread response frame")
                extent = 40 if mem.read(POLL + 0x11B8, 8) in (1, 5, 6) else 24
                check(mem.bytes_at(STACK + 0x2A0, extent) == mem.bytes_at(POLL + 0x11A8, extent),
                      "client rejection readback")
                break
            insn = m.cache.get(cursor)
            if insn is None:
                insn = m.cache[cursor] = X.decode(m.read_code, cursor)
            m.seen.add(cursor)
            cursor = m.step(insn)
        else:
            raise ValueError("client step budget")
        check(len(sent) > 5 and framed(sent[5:]) == sent, "outbound frame")
        req = sent[5:].hex()
    if pc == 0x5A6132B:
        check(mem.read(POLL + 0xDE0, 8) == 3 and dispatch is None, "error exit")
        outcome = "decode-error"
    elif pc == 0x5A5DBE9:
        outcome = "peers-call"
    elif pc == 0x5A5E1A7:
        outcome = "range-call"
    elif dispatch == "v2":
        check(mem.bytes_at(POLL + 0x11A8, 48) == bytes(range(48)), "cached status")
        outcome = "status-copy"
    else:
        tag, err, sub = struct.unpack("<3Q", mem.bytes_at(POLL + 0x11A8, 24))
        check(tag == 3 and err == 1 and sub < 7, "handler error representation")
        outcome = f"reply-{sub}"
        check(pc == 0x5A610D0 and len(server_bytes) > 5, "reply written")
        check(framed(server_bytes[5:]) == server_bytes, "reply header")
        reply = server_bytes[5:].hex()
    return (f"{label}|{consumed}|{charged}", req, outcome, reply, ",".join(events), payload.hex(), ",".join(map(str, run.reads)), limit)


def framed(data, marker=0):
    return len(data).to_bytes(4, "big") + bytes([marker]) + data


def cases():
    local = "127.0.0.1"
    for i, raw in enumerate(["", "00", "0001", "01", "02", "03", "fa", "fb01", "fc020000",
                             "fcffffffff", "fd", "fe", "ff", "fd00000000", "fe00000000",
                             "ff00000000", "00ff", "0000fe", "00fe" + "00"*8,
                             "0000ff" + "00"*8, "0000fd0100", "fb0100", "fc02000000",
                             "fb0000fb0100fc02000000", "fc00000000fd010000000000000002"]):
        yield f"prefix-{i}", framed(bytes.fromhex(raw)), local, "empty"
    for name, raw in (("peers", "0102"), ("status", "02ff"), ("blocks", "0003010201"),
                      ("same", "000000"), ("span99", "000063"), ("span100", "000064"),
                      ("limit", "02" + "ff" * 999)):
        yield name, framed(bytes.fromhex(raw)), local, "empty"
    for n in (9, 10, 11):
        yield f"rounds-{n}", framed(bytes([0, 1, n])), local, "empty"
    for marker in (1, 2, 255):
        for raw in ("01", "02ffff", "000301", "00292a", "0002"):
            data = bytes.fromhex(raw)
            body = F.lz4_block(data) if marker == 1 else data
            yield f"marker-{marker}-{raw}", framed(body, marker), local, "ring"
    # A single literal, one overlapped match, then five literal suffix bytes.
    for n in (1000, 1001):
        extra = n - 1 - 5 - 19
        compressed = struct.pack("<I", n) + b"\x1f\x02\x01\x00" + bytes([255]) * (extra // 255)
        yield f"expanded-{n}", framed(compressed + bytes([extra % 255, 0x50]) + b"abcde", 1), local, "empty"
    yield "wire-1001", (1001).to_bytes(4, "big") + b"\x00", local, "empty"
    yield "short-lz4", framed(b"\x02", 1), local, "empty"
    for ip in ("127.0.0.2", "10.1.2.3", "192.168.2.1", "172.15.255.255",
               "172.16.0.0", "172.31.255.255", "172.32.0.0", "192.0.2.1"):
        for raw in ("000301", "000102"):
            yield f"ip-{ip}-{raw}", framed(bytes.fromhex(raw)), ip, "empty"
    yield "known", framed(b"\x00\x01\x02"), "192.0.2.1", "member"
    for policy in ("limited", "ring"):
        for raw in ("00292a", "002a2a", "00282a", "00282b", "00292b", "002b2a", "000064"):
            yield f"{policy}-{raw}", framed(bytes.fromhex(raw)), local, policy
    boundaries = (0, 250, 251, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1)
    for a in boundaries:
        for b in boundaries:
            data = b"\0\xfd" + struct.pack("<Q", a) + b"\xfd" + struct.pack("<Q", b)
            yield f"large-{a}-{b}", framed(data), local, "empty"


def invoke(bin_path, rows):
    with tempfile.TemporaryFile(mode="w+t") as stdin, tempfile.TemporaryFile(mode="w+t") as stdout:
        stdin.writelines(row + "\n" for row in rows)
        stdin.seek(0)
        subprocess.run([str(bin_path)], stdin=stdin, stdout=stdout, check=True, timeout=90)
        stdout.seek(0)
        lines = stdout.read().splitlines()
    check(len(lines) == len(rows), "Rust row count")
    return lines


def measure(m, build):
    fixtures = list(cases())
    cases_seen = {}
    for name, wire, ip, policy in fixtures:
        check(name not in cases_seen, "duplicate name")
        cases_seen[name] = ingress(m, wire, ip, policy)
    probe = invoke(build / "debug/gossip-request-probe",
                   [f"1\t0\t1000\t{r[5] or '-'}" for r in cases_seen.values() if r[5] != "-"])
    typed = invoke(build / "wire",
                   [f"{wire.hex()}\t{ip}\t{policy}\t{cases_seen[name][3]}"
                    for name, wire, ip, policy in fixtures])
    header = ("case", "ip", "fixture", "frame", "decoded|used|charged", "request_write", "exit",
              "reply_write", "events", "body", "poll_read_sizes", "response_limit", "rust_probe", "rust_body",
              "rust_request", "rust_exit", "rust_reply", "rust_limit", "tx_frame", "rx_frame")
    tsv = ["\t".join(header)]
    counts = Counter()
    prefix = iter(probe)
    for (name, wire, ip, policy), result in zip(fixtures, typed, strict=True):
        row = cases_seen[name]
        logical, req, outcome, reply, events, body, reads, limit = row
        rust_probe = next(prefix) if body != "-" else "-"
        check(rust_probe == logical, (name, rust_probe, logical))
        rust = tuple(result.split("\t"))
        check(rust == (body, req, outcome, reply, limit), (name, rust, row))
        if req != "-":
            # Feed Rust's encoded request to #115 and compare the new handler result.
            second = ingress(m, framed(bytes.fromhex(rust[1])), ip, policy)
            check(second[0].split("|")[0] == logical.split("|")[0] and second[1:4] == row[1:4],
                  (name, "request re-entry", row, second))
            check(events.index("free") < events.index("dispatch"), "release order")
            counts["suffixes"] += int(int(logical.split("|")[1]) < len(body)//2)
            counts["request_writes"] += 1
        if reply != "-":
            # Read the Rust rejection back and compare active fields to the native handler's.
            raw = bytes.fromhex(rust[3])
            mem = m.memory
            mem.put_bytes(DATA, raw)
            mem.put_bytes(ENC, struct.pack("<5Q", 1, int(limit), DATA, len(raw), 0))
            m.run(0x5AAC7C0, {X.RDI: OUT, X.RSI: ENC})
            extent = 40 if outcome in ("reply-1", "reply-5", "reply-6") else 24
            check(mem.bytes_at(OUT, extent) == mem.bytes_at(POLL + 0x11A8, extent),
                  (name, "reply active fields"))
            check(mem.read(ENC + 24, 8) == 0, "rejection cursor")
            counts["reply_reads"] += 1
        counts[outcome] += 1
        # Each full header was checked against the recorded payload at poll_write.
        tx = framed(bytes.fromhex(req)).hex() if req != "-" else "-"
        rx = framed(bytes.fromhex(reply)).hex() if reply != "-" else "-"
        tsv.append("\t".join((name, ip, policy, wire.hex(), *row, rust_probe, *rust, tx, rx)))
    counts.update(cases=len(fixtures), prefix_decodes=len(probe))
    return cases_seen, counts, "\n".join(tsv) + "\n"


def controls(m, baseline):
    # Each mutation is local to a fresh decode cache in the interpreter.
    probes = [
        ("frame cap", 0x5A60F81, 0xE8, 0xE7, "same"),
        ("read inclusive", 0x5AB4C03, 0x83, 0x87, "limit"),
        ("tag charge", 0x5821167, 4, 5, "status"),
        ("scalar charge", 0x5821267, 8, 9, "same"),
        ("completion", 0x5A614B8, 1, 2, "peers"),
        ("peer exception", 0x5A5DC19, 0x7F, 0x7E, "same"),
        ("ordered range", 0x5A5DC36, 0x83, 0x87, "same"),
        ("span boundary", 0x5A5DCDA, 99, 98, "span99"),
        ("quota argument", 0x5A5DE32, 0x10, 0x11, "same"),
        ("lower bound", 0x5A5E15C, 0x76, 0x72, "ring-00282a"),
        ("upper bound", 0x5A5E166, 0x76, 0x72, "ring-00292a"),
        ("response limit", 0x5A6B681, 120, 121, "status"),
        ("decode selector", 0x5A6B6D1, 0, 1, "rounds-10"),
    ]
    fixtures = {name: (wire, ip, policy) for name, wire, ip, policy in cases()}
    rows = []
    for what, va, old, new, key in probes:
        check(m.image.blob[m.image.offset(va)] == old, what)
        m.cache.clear()
        m.patches = {va: new}
        try:
            changed = ingress(m, *fixtures[key])
            check(changed != baseline[key], "undetected")
            effect = [f"column {i}: {a} -> {b}" for i, (a, b) in
                      enumerate(zip(baseline[key], changed)) if a != b]
        except ValueError as error:
            if str(error) == "undetected":
                raise
            effect = [f"invariant: {error}"]
        finally:
            m.patches = {}
        rows.append(dict(name=what, va=hex(va), old=hex(old), new=hex(new), case=key, effect=effect))
    m.cache.clear()
    return rows


def static(m):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    image = m.image
    # Additional client context. Keep explicit marks separating static and interpreted rows.
    spans = ((0x5A6AA16, 0x5A6AA3E), (0x5A6B1BA, 0x5A6B1E2),
             (0x5A6B411, 0x5A6B452), (0x5A6B777, 0x5A6B799), (0x5A6B888, 0x5A6B8C6),
             (0x58606F0, 0x586074A), (0x4E46647, 0x4E4668D))
    selected = {image.fde(pc) for pc in m.seen | {a for a, _ in spans}}
    rows = ["start\tend\tfile_offset\tsha256\tvisited_sites\tdecoded_sites"]
    asm = ["va\tmode\tbytes\tassembly"]
    sites = set()
    for lo, hi in sorted(selected):
        offset = image.offset(lo)
        raw = image.blob[offset:offset + hi - lo]
        code = list(cs.disasm(raw, lo))
        check(sum(i.size for i in code) == len(raw), f"partial disassembly {lo:x}")
        n = 0
        for i in code:
            pc = i.address
            if pc in m.seen:
                sites.add(pc)
                mode = "interpreted"
                n += 1
            elif any(a <= pc < b for a, b in spans):
                mode = "static"
            else:
                continue
            asm.append(f"{pc:#x}\t{mode}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}".rstrip())
        rows.append(f"{lo:#x}\t{hi:#x}\t{offset:#x}\t{sha(raw)}\t{n}\t{len(code)}")
    check(sites == m.seen, f"unaligned {sites ^ m.seen}")
    slots = set(REL) | {0x64E0990, 0x64E1940} | set(F.SLOT_TARGETS) | set(F.GLOB_SLOTS)
    relocations = ["slot\ttype\taddend\tsym_index\timport"]
    for slot, kind, addend, sym in image.relocations():
        if slot in slots:
            relocations.append(f"{slot:#x}\t{kind}\t{addend:#x}\t{sym}\t{F.GLOB_SLOTS.get(slot, '-')}")
    check(len(relocations) == len(slots) + 1, "relocations")
    return {"fdes.tsv": rows, "instructions.tsv": asm, "relocations.tsv": relocations}


def inputs():
    files = [str(FRAME), "tools/x86_115.py", "tools/elf_index.py", "tools/fde_extents.py",
             "src/node115-gossip-rpc-request/lib.rs", "src/node115-gossip-rpc-request/probe.rs",
             "src/node115-gossip-rpc-request/Cargo.lock", "src/node115-u64-reader-state/lib.rs",
             "src/net-utils/Cargo.lock", "src/net-utils/src/tcp.rs", "src/net-utils/src/gossip.rs",
             "src/hl-node/src/loopback_sync.rs", "src/node-runtime/src/gossip_rpc.rs"]
    return {path: sha((ROOT / path).read_bytes()) for path in files}


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path, help="directory containing wire and debug/gossip-request-probe")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    image = X.load_image(expected=DIGEST)
    m = init(image)
    observations, counts, tsv = measure(m, args.build)
    static_rows = static(m)
    counts.update(interpreted_sites=len(m.seen), fdes=len(static_rows["fdes.tsv"]) - 1)
    mutations = controls(m, observations)
    counts.update(mutations=len(mutations))
    files = {k: "\n".join(v) + "\n" for k, v in static_rows.items()}
    files["comparison.tsv"] = tsv
    summary = {"target_sha256": DIGEST, "totals": dict(counts),
               "inputs_sha256": inputs(), "controls": mutations,
               "outputs_sha256": {k: sha(v.encode()) for k, v in files.items()}}
    files["results.json"] = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    for filename, data in files.items():
        path = HERE / filename
        if args.record:
            path.write_text(data, encoding="utf-8")
        else:
            check(path.read_bytes() == data.encode(), f"record drift in {filename}")
    print("RE-012-i11360-pair23-B-rpc-dispatch", DIGEST)
    print(json.dumps(dict(counts), sort_keys=True))
    print("All selected comparisons and controls passed. Captured binary executed: false.")


if __name__ == "__main__":
    main()
