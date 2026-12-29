"""RE-005 nested UnexpectedVariant paths using the adjacent static replay."""
import sys
import json
import hashlib
import struct
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "nonzero-display"))
from replay import X, compare, common, seen, display, debug, evidence, img, md

def render(error, mode, fail, slots, patches=None, extra=(), real=()):
    cpu = X.Machine(img, patches)
    cpu.real = {debug, *common.values(), *slots.values(), *real}
    mem = cpu.memory
    mem.statics.update(common | slots)
    for address, data in extra:
        mem.put_bytes(address, data)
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


def run(case, mode, fail, patches=None):
    found, kind, *values = map(int, case.split())
    name, allowed, data = [X.HEAP_BASE+n*256 for n in range(6, 9)]
    text = b'Result'
    record = struct.pack("<IIQQQ", 5, found, name, len(text), allowed)
    variants = (struct.pack("<QQ", data, len(values)) if kind else
                struct.pack("<QII", 0, *values))
    extra = [(name, text), (allowed, variants), (data, struct.pack(f"<{len(values)}I", *values))]
    return render(record, mode, fail, edges, patches, extra, real)


cases = ["2 0 0 1", "251 0 0 1", "4294967295 0 0 1",
         "9 1", "10 1 0", "10000 1 17 17 3 4294967295"]
compare(cases, run)
evidence(5, 0x1608c29, edges, {
    0x1608c67: (24, 0x6403240), 0x160931d: (0, 0x64df700),
    0x1608c6e: (0, 0x64dfad0), 0x1608c8f: (24, 0x6403260),
    0x1608cab: (24, 0x64031c0), 0x16091ca: (24, 0x6403300),
    0x16091d1: (0, 0x64dfad0), 0x16091f2: (24, 0x64031c0)}, real)
for va, old, new in [(0x1608c36, 4, 0), (0x1608c7b, 9, 8),
                     (0x1608c97, 7, 6), (0x168977a, 34, 39)]:
    assert img.blob[img.offset(va)] == old
    bad = run(cases[2], 1, 0, {va:new})
    assert bad[0] == 0 and bad != run(cases[2], 1, 0)
    print("rejected", hex(va), old, new, bad)

# Derive direct destinations from the placed Rust bodies, independently
# of the interpreter's dispatch. All three bodies are compared above.
packet = Path(__file__).resolve().parents[2] / "RE-005-node115-bincode-fork-cgu-reloc-placements"
rows = json.loads((packet / "linked-comparison.json").read_text(encoding="utf-8"))["windows"]
placed = (packet / "linked-code.bin").read_bytes()
expected = {0x1609173: 0x1609640, 0x160929d: 0x1609640,
            0x16096a0: 0x1608170, 0x160970c: 0x1608170, 0x16097cf: 0x1608170}
for start in (0x1609100, 0x1609640, 0x1608170):
    row = next(w for w in rows if int(w["start"], 16) == start)
    _, end = img.exact_fde(start)
    off = row["linked_offset"]
    body = placed[off:off+end-start]
    assert hashlib.sha256(body).hexdigest() == row["linked_sha256"]
    assert body == img.blob[img.offset(start):img.offset(start)+end-start]
    for ins in md.disasm(body, start):
        if ins.address in expected:
            assert ins.address in seen and ins.mnemonic == "call" and ins.bytes[0] == 0xe8
            dest = ins.address + ins.size + int.from_bytes(ins.bytes[1:], "little", signed=True)
            assert dest == expected.pop(ins.address)
            print("compiled call", hex(ins.address), ins.bytes.hex(), hex(dest))
assert not expected
