"""Read #115 as data and compare decoder errors with local Rust probes."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
import x86_115 as X

assert X.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
img = X.load_image()
rel = img.relative()
seen = set()
debug = 0x16087a0
entries = {"u32": 0x5821150, "u64": 0x5821250, "usize": 0x5821340}
edges = {
    0x64e7f70: 0x5822490, 0x64e6c38: 0x58225c0, 0x64e7f80: 0x5822710,
    0x64e7f78: 0x5822700, 0x64dfad0: 0x167d950, 0x6403200: 0x1609a40,
    0x6403220: 0x1609930, 0x64e00a0: 0x1686bd0, 0x6407910: 0x1686bd0,
}
print("Linux x86-64 #115", X.SHA256, sys.version.split()[0], capstone.__version__)
for tool in ("rustc", "cargo"):
    print(subprocess.check_output([tool, "-V"], text=True).strip())
for path in ("tools/x86_115.py", "src/bincode-fork/Cargo.lock",
             "src/bincode-fork/src/error.rs", "src/bincode-fork/src/de.rs"):
    print(path, hashlib.sha256(Path(path).read_bytes()).hexdigest())
for slot, address in edges.items():
    assert rel[slot] == address
    print("RELATIVE", hex(slot), hex(address))
names = {}
for index in range(13):
    slot = 0x6403308 + index * 8
    names[slot] = rel[slot]
    size, = struct.unpack_from("<Q", img.blob, img.offset(0x46aa30 + index * 8))
    pos = img.offset(rel[slot])
    print(index, hex(slot), hex(rel[slot]), size, img.blob[pos:pos+size].hex())


def machine(patches=None):
    cpu = X.Machine(img, patches)
    cpu.real = set(edges.values())
    cpu.memory.statics.update(edges)
    cpu.memory.statics.update(names)
    return cpu


def decode(kind, marker, size, patches=None):
    cpu = machine(patches)
    width = 4 if kind == "u32" else 8
    mem = cpu.memory
    out, dec, buf = [X.HEAP_BASE + n*256 for n in (1, 2, 3)]
    mem.put_bytes(out, b'\xcc'*32)
    mem.put_bytes(buf, bytes([marker]) + b'\xab'*(size-1))
    mem.put_bytes(dec, struct.pack("<5Q", int(size > 1), width+7, buf, size, 7))
    cpu.run(entries[kind], {X.RDI: out, X.RSI: dec})
    seen.update(cpu.seen)
    ptr, left, claimed = struct.unpack("<3Q", mem.bytes_at(dec+16, 24))
    assert ptr == buf + size - left
    error = mem.bytes_at(out, 3)
    assert error[0] == 3
    return error, size-left, claimed


def render(error, pretty, fail, patches=None):
    cpu = machine(patches)
    mem = cpu.memory
    arg, value, fmt, table, sink = [X.HEAP_BASE+n*256 for n in range(1, 6)]
    mem.write(arg, 8, value)
    mem.put_bytes(value, error)
    mem.put_bytes(fmt, struct.pack("<3Q", sink, table, pretty << 23))
    mem.write(table+24, 8, 0xf0000010)
    calls = []

    def write(m):
        assert m.regs[X.RDI] == sink
        calls.append(mem.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).hex())
        m.regs[X.RAX] = int(len(calls) == fail)

    cpu.slots[0xf0000010] = write
    cpu.run(debug, {X.RDI: arg, X.RSI: fmt})
    seen.update(cpu.seen)
    return cpu.regs[X.RAX] & 255, calls


cases, results = [], []
for kind in entries:
    width = 4 if kind == "u32" else 8
    for marker in range(253 if width == 4 else 254, 256):
        for size in (1, width, width+1):
            error, consumed, claimed = decode(kind, marker, size)
            print(kind, marker, size, error.hex(), consumed, claimed)
            for pretty in (0, 1):
                status, writes = render(error, pretty, 0)
                assert status == 0
                for fail in range(len(writes)+2):
                    status, trace = render(error, pretty, fail)
                    assert status == int(0 < fail <= len(writes))
                    assert trace == writes[:fail or None]
                    cases.append(f"{kind} {marker} {size} {pretty} {fail}")
                    results.append(f"{consumed} {claimed} {status} {','.join(trace)}")
for executable in sys.argv[1:]:
    rust = subprocess.check_output([executable], input='\n'.join(cases)+'\n', text=True)
    assert rust.splitlines() == results, next((c, a, b) for c, a, b in
        zip(cases, results, rust.splitlines(), strict=True) if a != b)
    print("matched", len(results), hashlib.sha256(Path(executable).read_bytes()).hexdigest())
assert len(sys.argv) == 3
for case, result in zip(cases, results, strict=True):
    print(case, result, sep='\t')
print("failures", sum(r.split()[2] == '1' for r in results))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start in sorted({debug, *entries.values(), *edges.values()}):
    _, end = img.exact_fde(start)
    pos = img.offset(start)
    body = img.blob[pos:pos+end-start]
    ins = list(md.disasm(body, start))
    assert sum(x.size for x in ins) == len(body)
    print(hex(start), hex(end), hashlib.sha256(body).hexdigest(),
          sum(x.address in seen for x in ins), "of", len(ins))
    for x in ins:
        if x.address in seen:
            seen.remove(x.address)
            print(hex(x.address), x.bytes.hex(), (x.mnemonic+' '+x.op_str).rstrip())
assert not seen
error = decode("u32", 255, 1)[0]
for va, old, new in [(0x1608abe, 1, 2), (0x1608ac2, 2, 1)]:
    assert img.blob[img.offset(va)] == old
    bad = render(error, 0, 0, {va:new})
    assert bad != render(error, 0, 0)
    print("rejected", hex(va), old, new, bad)
for marker, va in [(254, 0x5821309), (255, 0x5821321)]:
    assert img.blob[img.offset(va)] == 2
    original = decode("u64", marker, 9)
    changed = decode("u64", marker, 9, {va:3})
    assert changed[1:] == original[1:]
    assert render(original[0], 0, 0) != render(changed[0], 0, 0)
    print("rejected", hex(va), original[0].hex(), changed[0].hex(), changed[1:])

# Bind the exercised sites back to prior independent compiled windows.
registry = json.loads(Path("research/byte-windows/fp-serialization.json").read_text(encoding="utf-8"))
windows = {w["start"]: w for w in registry["windows"]}
compiled = {}
for start in sorted({debug, *entries.values(), *edges.values()} - {0x167d950, 0x1686bd0}):
    row = windows[start]
    source = row["source"]
    assert source["encoding"] == "binary"
    _, end = img.exact_fde(start)
    assert row["end"] == end and source.get("length", end-start) == end-start
    off = source.get("offset", 0)
    data = Path(source["path"]).read_bytes()[off:off+end-start]
    assert hashlib.sha256(data).hexdigest() == source["body_sha256"]
    pos = img.offset(start)
    assert data == img.blob[pos:pos+len(data)]
    compiled[start] = data
    print("raw equal", row["id"], len(data), source["path"], off)
print("existing bytes", sum(map(len, compiled.values())))
md.detail = True
calls = 0
for start, data in compiled.items():
    for ins in md.disasm(data, start):
        if ins.mnemonic != "call" or not ins.op_str.startswith("qword ptr [rip"):
            continue
        slot = ins.address + ins.size + ins.operands[0].mem.disp
        if slot in edges and edges[slot] in compiled:
            print("compiled call", hex(ins.address), hex(slot), hex(rel[slot]))
            calls += 1
assert calls == 17
for site, offset, expected in [(0x1608af3, 24, 0x1609a40),
                               (0x1608b1b, 24, 0x1609930),
                               (0x1608afa, 0, 0x167d950)]:
    ins = next(md.disasm(compiled[debug][site-debug:], site))
    slot = site + ins.size + ins.operands[1].mem.disp + offset
    assert rel[slot] == expected
    print("compiled field", hex(site), hex(slot), hex(expected))
