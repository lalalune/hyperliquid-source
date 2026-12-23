"""Verify both sites and their joins using #115 ELF VAs."""
import hashlib
import sys
from pathlib import Path
import struct
import subprocess

from check import NODE, HELPER, MASK, extract, decode, show, require, trace, evaluate


def rip(i):
    return i.address + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True)


def edge(i, op, dest):
    require((i.mnemonic, i.op_str) == (op, hex(dest)), "wrong edge")


def verify(body, start, site, high, div, end):
    ins = decode(body, start)
    idx = {i.address: n for n, i in enumerate(ins)}
    calls = [i.address for i in ins if (i.mnemonic, i.op_str) == ("call", hex(HELPER))]
    require(calls == [site], "helper call")
    n = idx[site]
    prefix = ins[n+1:n+5]
    require([i.mnemonic for i in prefix] == ["test", "js", "pxor", "cvtsi2sd"]
            and [prefix[k].op_str for k in (0, 2, 3)] ==
            ["rax, rax", "xmm0, xmm0", "xmm0, rax"], "low arm")
    edge(prefix[1], "js", high)
    fix = ins[idx[high]:idx[high]+8]
    require([(i.mnemonic, i.op_str) for i in fix[:-1]] == [
        ("mov", "rdx, rax"), ("and", "eax, 1"), ("pxor", "xmm0, xmm0"),
        ("shr", "rdx, 1"), ("or", "rdx, rax"), ("cvtsi2sd", "xmm0, rdx"),
        ("addsd", "xmm0, xmm0")], "high arm")
    edge(fix[-1], "jmp", ins[n+5].address)
    require(all(i.mnemonic in ("mov", "lea") and "xmm" not in i.op_str
                for i in ins[n+5:idx[div]]), "join")
    scale = ins[idx[div]]
    require(scale.mnemonic == "divsd" and scale.op_str.startswith("xmm0, qword ptr [rip")
            and rip(scale) == 0x4599a0, "divisor")
    if start == 0x5eefda0:
        require(ins[n-6].op_str == "edx, 0xc" and rip(ins[n-5]) == 0x4382fb,
                "label")
        edge(ins[n-2], "call", 0x63f10f0)
        edge(ins[idx[div]+1], "call", 0x63f12c0)
    else:
        edge(ins[idx[div]+2], "call", 0x5eec680)
    return ins[n-(6 if start == 0x5eefda0 else 1):idx[end]], fix


bodies = extract({HELPER: HELPER+37, 0x5eefda0: 0x5ef0360, 0x5ef8360: 0x5ef94ee})
helper = trace(bodies[HELPER])
for args in [(0x5eefda0, 0x5eeff28, 0x5ef02d0, 0x5eeff42, 0x5eeff4f),
             (0x5ef8360, 0x5ef841f, 0x5ef9383, 0x5ef8453, 0x5ef8463)]:
    start, site, high, div, end = args
    body = bodies[start]
    main, fix = verify(body, *args)
    show(main)
    show(fix)
    for va in [site+1, high+26, div+4]:
        bad = bytearray(body)
        bad[va-start] ^= 1
        try:
            verify(bytes(bad), *args)
        except ValueError as error:
            print("rejected", hex(va), error)
        else:
            raise ValueError("missed mutation")

sections = subprocess.check_output(["readelf", "-WS", NODE], text=True)
line, = [s for s in sections.splitlines() if " .rodata " in s]
print(line)
addr, offset, size = (int(x, 16) for x in line.split()[3:6])
with NODE.open("rb") as f:
    for va, length in [(0x4382fb, 12), (0x4599a0, 8)]:
        require(addr <= va < va+length <= addr+size, "rodata")
        f.seek(offset+va-addr)
        raw = f.read(length)
        print(hex(va), raw.hex(), repr(raw))
        if length == 12:
            require(raw == b" last_secs: ", "text label")
        else:
            divisor, = struct.unpack("<d", raw)
            require(divisor == 1e6, "scale")
sys.path.insert(0, str(Path("tools").resolve()))
import snapshot_consumer_efda0_115 as text_model
import snapshot_consumer_8360_115 as map_model

for model in (text_model, map_model):
    print(model.__name__, hashlib.sha256(Path(model.__file__).read_bytes()).hexdigest())
print("last prev rax high scaled text map")
for last, prev in [(1500000000, 1500000000), (10**9, 1500000000),
                   (1500000000, 10**9), (2**63-1, 0), (2**63, 0),
                   (2**63+1025, 0), (MASK, 0), (1, MASK)]:
    _, value = evaluate(helper, last, prev)
    high = value >= 2**63
    converted = 2.0 * float((value >> 1) | (value & 1)) if high else float(value)
    require(converted == float(max(last-prev, 0)), "conversion")
    scaled = converted / divisor
    snap = dict(name="fixture", capacity=1, counts=[0]*14, values=[0]*14,
                last_value=last, prev_value=prev)
    mapped = map_model.build_map(snap, last)["secs_for_last_collection"]
    full = dict(snap, usage=0, table_size=0, occupancy=0, sequence=1, no_progress=0)
    line = text_model.render_snapshot(full, [{"slot": 1, "value": last}])
    rendered = line.split(" last_secs: ")[1].split()[0]
    for model in (text_model, map_model):
        require(model.elapsed_ns(last, prev) == value, model.__name__)
    print(last, prev, value, high, scaled, rendered, mapped)
    require(rendered == format(scaled, ".6g") and mapped == format(scaled, ".6f"),
            "rendered duration")
