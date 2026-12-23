"""Check ledger growth through the four Rust allocator call sites."""
import json
import struct
from hashlib import sha256
from pathlib import Path
from edges import node, exe, target, built, read, dest, symbol, pair, follow, symbols

if not __debug__:
    raise RuntimeError("assertions required")

root = Path("research/work-items/RE-002-node115-jemalloc-source-link")
report = (root / "linked-comparison.json").read_bytes()
code = (root / "linked-code.bin").read_bytes()
assert sha256(report).hexdigest() == "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0"
assert sha256(code).hexdigest() == "b8849a4a3fbd2e57104fe46e81b39073fa0f42248068716f01ed51438786df9e"
rows = json.loads(report)["records"]


def slot(elf, pc):
    b = read(elf, pc, 6)
    assert b[:2] == b'\xff\x15'
    return dest(pc, b, 2)


append, size = symbol("6ledger6append")
print("append", hex(append), read(exe, append, size).hex())
follow((slot(node, 0x51ca538), slot(exe, append+23)), 0x5962a80, "8grow_one17")
finish, error = pair(0xfbaef8, 0x5962a80, 100, "8grow_one17", [54, 96])
assert finish == (0x5963650, symbol("11finish_grow17")[0])
follow(error, 0x141e264, "12handle_error")
fields = [111, 125, 168, 179]
edges = pair(0xfbb39c, finish[0], 233, "11finish_grow17", fields)
x, y = [read(e, a, 233) for e, a in zip((node, exe), finish)]
mask = {j for f in fields for j in range(f, f+4)}


def matches(buf):
    return len(buf) == len(x) and all(buf[j] == v for j, v in enumerate(x) if j not in mask)


assert matches(y) and not matches(y[:-1])
for j in range(len(y)):
    corrupted = bytearray(y)
    corrupted[j] ^= 1
    assert matches(corrupted) == (j in mask)

for f, (t, b), suffix in zip(fields, edges, ["rallocx", "realloc", "mallocx", "malloc"], strict=True):
    name = "_rjem_" + suffix
    sym, = [s for s in symbols if s.name == name]
    row, = [r for r in rows if r["builds"][0]["symbol"] == name]
    a = row["start"]
    n = row["end"] - a
    assert sym["st_size"] == n
    off = row["offset"]
    frame = row["fde"]
    delta, length = struct.unpack("<iI", read(node, frame+8, 8))
    assert (frame+8+delta, length) == (a, n)
    body = read(node, a, n)
    assert body == code[off:off+n] and sha256(body).hexdigest() == row["sha256"]
    assert (slot(node, finish[0]+f-2), slot(exe, finish[1]+f-2)) == (t, b)

    def resolved(buf):
        return target[t] == a and built.get(dest(finish[1], buf, f)) == sym["st_value"]

    assert resolved(y)
    for j in range(f, f+4):
        corrupted = bytearray(y)
        corrupted[j] ^= 1
        assert not resolved(corrupted)
    print(name, "target call/slot/function/FDE", *map(hex, (finish[0]+f-2, t, a, frame)),
          "probe slot/function", hex(b), hex(built[b]), "probe size", sym["st_size"],
          "RE-002 bytes", n, row["sha256"])

print(json.dumps(dict(raw=sum(i == j for i, j in zip(x, y)), length=len(x),
                      outside=len(x)-len(mask), fields=fields, controls=len(x),
                      target_sha256=sha256(x).hexdigest(), probe_sha256=sha256(y).hexdigest())))
