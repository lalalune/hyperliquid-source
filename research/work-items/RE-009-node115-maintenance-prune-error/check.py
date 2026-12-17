"""Read selected #115 call edges and cleanup entries without executing the ELF."""
import hashlib
import struct
import subprocess
from pathlib import Path

if not __debug__:
    raise SystemExit("Assertions required")

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest)
rel = {}
for row in subprocess.check_output(["readelf", "-Wr", node], text=True).splitlines():
    fields = row.split()
    if len(fields) == 4 and fields[2] == "R_X86_64_RELATIVE":
        rel[int(fields[0], 16)] = int(fields[3], 16)


def check(buf):
    def edge(pc, opcode, dest):
        off = pc - 0x1000
        assert buf[off:off+len(opcode)] == opcode
        end = pc + len(opcode) + 4
        slot = end + struct.unpack_from("<i", buf, end-0x1004)[0]
        assert rel.get(slot) == dest
        return slot

    for pc, target in [(0x4d98e7d, 0x38c56f0), (0x4d98e8b, 0x1564120),
                       (0x15641f8, 0x5c87d50), (0x15641b8, 0x150b310),
                       (0x4d98f6c, 0x457c3f0)]:
        edge(pc, b"\xff\x15", target)
    edge(0x1564129, b"\x48\x8b\x1d", 0x64f06c0)
    assert rel[0x64f06c0] == 0x17785f0
    loc = edge(0x15641a7, b"\x48\x8d\x0d", 0x442e9e)
    size, line, col = struct.unpack_from("<QII", buf, loc-0x2000+8)
    assert (buf[rel[loc]:rel[loc]+size], line, col) == (b"base/src/u.rs", 665, 9)
    assert buf[0x156313b:0x1563145].hex() == "0fb6434804ed3c017679"
    # Four ULEB128 fields at each selected LSDA call-site offset.
    for base, pos, call, pad in [(0x1564120, 0x17a5a1, 0x15641b8, 0x1564203),
                                 (0x1564120, 0x17a5ac, 0x15641f8, 0x1564203),
                                 (0x4d98c40, 0x376170, 0x4d98e8b, 0x4d98f59)]:
        it = iter(buf[pos:pos+12])

        def uleb():
            n = 0
            for i, byte in enumerate(it):
                n |= (byte & 127) << (7*i)
                if byte < 128:
                    return n
            raise AssertionError

        start, length, landing, action = (uleb() for _ in range(4))
        assert base+start <= call and call+6 <= base+start+length
        assert base+landing == pad and action == 0


check(data)
print("5 indirect calls, config, base/src/u.rs:665:9, tag gate, 3 cleanup rows OK")
corrupt = bytearray(data)
for offset in (0x4d97e8d, 0x1563140, 0x63fc580, 0x17a5a4, 0x17a5af, 0x376173):
    corrupt[offset] ^= 1
    try:
        check(corrupt)
    except AssertionError:
        print(f"rejected bit flip at file offset {offset:#x}")
    else:
        raise SystemExit("accepted corruption")
    corrupt[offset] ^= 1
