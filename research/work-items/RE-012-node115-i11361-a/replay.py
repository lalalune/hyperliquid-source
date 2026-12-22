"""Offline comparison of compact ust -> InfoApiServer against two #115 FDEs."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
import x86_115 as x

if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
blob = x.BINARY.read_bytes()
assert hashlib.sha256(blob).hexdigest() == digest
image = x.Image(blob)
print("RE-012 #11361 Linux x86-64 #115", digest)
print("python3 -B research/work-items/RE-012-node115-i11361-a/replay.py")
packet = Path(__file__).resolve().parent
build = Path("work/i11361-a/build")
subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                "--target-dir", build, "--manifest-path", packet / "Cargo.toml"], check=True)

cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
lookup, writer = 0x2b7cdb0, 0x2ee27b0
for start, sites in {
    0x2a55500: [0x2a55634, 0x2a557c6],
    0x5481900: [0x5481b43, 0x5481b61],
    0x46a4900: [0x46a49d0, 0x46a49e7, 0x46a49f3, 0x46a4a31],
    lookup: [0x2b7cfde, 0x2b7cfe8, 0x2b7cff4, 0x2b7d000, 0x2b7d00f,
             0x2b7d025, 0x2b7d027, 0x2b7d079, 0x2b7cdfc],
    writer: [0x2ee27bc, 0x2ee27fe, 0x2ee29b9, 0x2ee29ca, 0x2ee29fb],
}.items():
    _, end = image.exact_fde(start)
    print(f"FDE {start:#x}..{end:#x}")
    offset = image.offset(start)
    code = {i.address: i for i in cs.disasm(blob[offset:offset+end-start], start)}
    for site in sites:
        i = code[site]
        print(f"{site:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        if start == 0x2a55500:
            assert i.mnemonic == "call" and int(i.op_str, 16) == lookup
assert blob[image.offset(0x929376):image.offset(0x929376)+3] == b"ust"
capture = Path("research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv")
assert "0.4\tust\t0x968\t0x6479420\t0x46a4900\t0x46a0fb0" in capture.read_text().splitlines()
rel = image.relative()
slot = 0x64df508
assert (slot, 6, 0, 7) in image.relocations()
sym = image.named[".dynsym"]["offset"] + 7*24
name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", blob, sym)[0]
assert blob[name:name+7] == b"memcpy\0"


def memcpy(cpu):
    dst, src, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
    assert n <= 32
    cpu.memory.copy(dst, src, n)
    cpu.regs[x.RAX] = dst


def oracle(query, rows, patches=None):
    cpu = x.Machine(image, patches)
    cpu.real = {0x4716b00, 0x24cd450, 0x2ebd0a0, 0x2ecabd0}
    mem = cpu.memory
    mem.statics.update(rel)
    mem.statics[slot] = slot
    cpu.slots[slot] = memcpy
    base = x.HEAP_BASE
    key, result, buf, vec = (base+n for n in (0x6000, 0x6100, 0x6200, 0x6400))
    mem.put_bytes(key, query)
    mem.put_bytes(base+0x9000, rows)
    mem.write(base+0x14e0, 8, base+0x9000)
    mem.write(base+0x14e8, 8, len(rows)//96)
    mem.write(result, 1, 255)
    assert cpu.run(lookup, {x.RDI: result, x.RSI: base, x.RDX: key}) == result
    tag = mem.read(result, 1)
    assert 0x2b7cfde in cpu.seen and tag in (0, 1)
    mem.write(vec, 8, 256)
    mem.write(vec+8, 8, buf)
    mem.write(vec+32, 8, vec)
    assert cpu.run(writer, {x.RDI: result, x.RSI: vec+32}) == 0
    assert (0x2ee27cc, 0x2ee2987)[tag] in cpu.seen
    return tag, mem.bytes_at(buf, mem.read(vec+16, 8)), cpu.steps


def rust(query, rows, height=41, identity=0x9000, length=None):
    compact = bytearray(0x42c8)
    struct.pack_into("<Q", compact, 0x28, height)
    count = len(rows)//96 if length is None else length
    struct.pack_into("<QQQ", compact, 0x968, count+2, identity, count)
    struct.pack_into("<Q", compact, 0x998, count)
    body = b'{"type":"userRole","user":"0x'+query.hex().encode()+b'"}'
    frame = compact + struct.pack("<QQ", 0x9000, len(rows)) + rows + body
    return subprocess.check_output([build/"debug/ust-info-consumer"], input=frame).removesuffix(b"\n")


key = bytes(range(1, 21))
row = bytearray(96)
row[72:92] = key
cases = [("empty", key, b""), ("present", key, row)]
changed = row.copy()
changed[8:28] = key[::-1]
cases.extend([("value-change", key, changed), ("value-decoy", key[::-1], changed)])
for pos in range(20):
    other = bytearray(key)
    other[pos] ^= 128
    cases.append((f"flip-{pos}", other, row))
for label, query, rows in cases:
    tag, body, steps = oracle(query, rows)
    got = rust(query, rows)
    print(label, "steps", steps, "tag", tag, "target", body.decode(), "rust", got.decode())
    assert got == b"200 " + body
for label, rows, options in [
    ("truncated", row[:-1], dict(length=1)), ("bad-id", row, dict(identity=7)),
    ("stale", row, dict(height=40)), ("indexed", row*2, {}),
    ("oversize", row, dict(length=2**64-3)),
]:
    got = rust(key, rows, **options)
    print(label, got.decode())
    assert got == b"unavailable"
for at in (0x2b7d004, 0x2b7d013, 0x2b7d025):
    tag, bad, _ = oracle(key, row, {at: blob[image.offset(at)] ^ 1})
    print(f"mutant {at:#x}", tag, bad.decode(), "mismatch")
    assert rust(key, row) != b"200 " + bad
print(len(cases), "exact body matches, 5 admission controls, 3 detected instruction mutations")
