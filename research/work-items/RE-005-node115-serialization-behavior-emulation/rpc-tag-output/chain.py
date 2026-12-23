"""RE-005 nested UnexpectedVariant paths using the adjacent static replay."""
import sys
import json
import hashlib
import struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "nonzero-display"))
from replay import X, common, seen, display, debug, evidence, img, md

def render(error, mode, fail):
    cpu = X.Machine(img)
    cpu.real = {debug, *common.values(), *edges.values(), *real}
    mem = cpu.memory
    mem.statics.update(common | edges)
    arg, value, fmt, table, sink = [X.HEAP_BASE+n*256 for n in range(1, 6)]
    mem.write(arg, 8, value)
    mem.put_bytes(value, error)
    mem.put_bytes(fmt, struct.pack("<3Q", sink, table, (mode & 1) << 23))
    mem.write(table+24, 8, 0xf0000010)
    mem.write(table+32, 8, 0xf0000020)
    calls = []

    def char(m):
        assert m.regs[X.RDI] == sink
        calls.append("c" + chr(m.regs[X.RSI] & 0xffffffff).encode().hex())
        m.regs[X.RAX] = int(len(calls) == fail)

    cpu.slots[0xf0000020] = char

    def write(m):
        assert m.regs[X.RDI] == sink
        calls.append("s" + mem.bytes_at(m.regs[X.RSI], m.regs[X.RDX]).hex())
        m.regs[X.RAX] = int(len(calls) == fail)

    cpu.slots[0xf0000010] = write
    cpu.run(display if mode >= 2 else debug, {X.RDI: value if mode >= 2 else arg, X.RSI: fmt})
    seen.update(cpu.seen)
    return cpu.regs[X.RAX] & 255, calls


edges = {0x6407918: 0x1686b70, 0x6403240: 0x1609310, 0x64df700: 0x1689750, 0x6403260: 0x1609100,
         0x64031c0: 0x1608170, 0x6403300: 0x1607c70, 0x64dfa00: 0x167e9d0}
real = (0x1686260, 0x1609640)


import subprocess
from replay import rel

reader = 0x5821150
slow = 0x5822490
parents = [0x5aac6a0, 0x5aac7c0]
visited = set()


def decode(kind, wire, patch=None):
    cpu = X.Machine(img, patch)
    cpu.real = {reader, slow}
    m = cpu.memory
    assert rel[0x64e7f70] == slow
    m.statics[0x64e7f70] = slow
    out, state, buf = [X.HEAP_BASE+i*256 for i in (1, 2, 3)]
    m.put_bytes(out, b'\xa5'*128)
    m.put_bytes(buf, wire)
    m.put_bytes(state, struct.pack('<5Q', 1, 32, buf, len(wire), 0))
    cpu.run(parents[kind], {X.RDI: out, X.RSI: state})
    if not patch:
        visited.update(cpu.seen)
    ptr, left, charge = struct.unpack('<3Q', m.bytes_at(state+16, 24))
    assert ptr+left == buf+len(wire)
    if kind:
        assert m.read(out, 8) == 5
    return left, charge, m.bytes_at(out+8*kind, 32)


def check(fixtures, entries):
    print("Linux x86-64 #115", X.SHA256, sys.version.split()[0])
    for tool in ("rustc", "cargo"):
        print(subprocess.check_output([tool, "-V"], text=True).strip())
    for path in ("tools/x86_115.py", "src/bincode-fork/Cargo.lock",
                 "src/bincode-fork/src/error.rs", "src/bincode-fork/src/de.rs"):
        print(path, hashlib.sha256(Path(path).read_bytes()).hexdigest())
    rows, expected = [], []
    for kind, wire, found, name, size, bounds, maximum in fixtures:
        left, charge, error = decode(kind, wire)
        assert error[0] == 5 and struct.unpack_from("<IQQQ", error, 4) == (found, name, size, bounds)
        for va, n in [(name,size), (bounds,16)]:
            data = img.blob[img.offset(va):img.offset(va)+n]
            print("data", hex(va), data.hex())
        assert data == struct.pack("<QII", 0, 0, maximum)
        print("record", kind, wire.hex(), error.hex(), left, charge)
        for mode in range(4):
            status, writes = render(error, mode, 0)
            assert status == 0
            for fail in range(len(writes)+2):
                # Only selected intermediate failures to bound log volume.
                if fail not in (0, 1, len(writes)//2, len(writes), len(writes)+1):
                    continue
                err, trace = render(error, mode, fail)
                assert err == int(0 < fail <= len(writes)) and trace == writes[:fail or None]
                rows.append(f"{kind} {wire.hex()} {mode} {fail}")
                expected.append(f"{left} {charge} {err} {','.join(trace)}")
    assert len(sys.argv) == 3
    for path in sys.argv[1:]:
        rust = subprocess.check_output([path], input='\n'.join(rows)+'\n', text=True)
        for row, a, b in zip(rows, expected, rust.splitlines(), strict=True):
            assert a == b, (row, a, b)
        print("matched", len(rows), hashlib.sha256(Path(path).read_bytes()).hexdigest())
    for row, line in zip(rows, expected):
        print(row, line)
    evidence(5, 0x1608c29, edges, {}, real)
    windows = {}
    for file in ("fp-transport", "fp-serialization"):
        path = Path("research/byte-windows") / (file+".json")
        windows.update({w["start"]: w for w in json.loads(path.read_text())["windows"]})
    left = visited.copy()
    for start in [*entries, reader, slow]:
        _, end = img.exact_fde(start)
        src = windows[start]["source"]
        off = src["offset"]
        body = Path(src["path"]).read_bytes()[off:off+end-start]
        assert hashlib.sha256(body).hexdigest() == src["body_sha256"]
        assert body == img.blob[img.offset(start):img.offset(start)+end-start]
        print("raw", hex(start), hex(end), src)
        for i in md.disasm(body, start):
            if i.address in left:
                left.remove(i.address)
                print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
                if i.mnemonic == "call":
                    if i.bytes[0] == 0xe8:
                        assert i.operands[0].imm == reader
                    else:
                        slot = i.address+i.size+i.operands[0].mem.disp
                        assert slot == 0x64e7f70 and rel[slot] == slow
                        print("RELATIVE", hex(slot), hex(slow))
    assert not left
