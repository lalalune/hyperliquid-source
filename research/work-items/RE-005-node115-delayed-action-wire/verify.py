"""Two #115 DelayedAction writers and their nested MessagePack records."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-named-wire"))
import probes as named

signing = named.signing
require = signing.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BORROWED, INLINE = 0x2755900, 0x2755c50
NUMBERS = [0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1]


def envelope(oracle, entry, native, objects, keys, human):
    def run(machine, memory):
        loc = signing.ACT
        memory.put_bytes(loc, native)
        for ptr, data in objects:
            memory.put_bytes(ptr, data)
        ser, vec, out = loc + 0x500, loc + 0x600, signing.model.HEAP_BASE + 0x200000
        memory.put_bytes(vec, struct.pack("<3Q4B", 0x40000, out, 0, 0, 0, human, keys))
        memory.put_bytes(ser, struct.pack("<Q4B", vec, 0, 0, human, keys))
        machine.run(entry, {signing.RDI: signing.OUT, signing.RSI: loc,
                            signing.RDX: ser if entry == BORROWED else vec})
        require(memory.read(signing.OUT, 8) == 0x8000000000000004, "writer status")
        return memory.bytes_at(out, memory.read(vec+16, 8))
    return oracle.evaluate(run)


def records(oracle, image):
    specs = signing.layouts()
    arms = signing.rows(HERE.parent / "RE-010-action-serialize-tag-dispatch-115/arms.tsv")
    arms = [r for r in arms if int(r["fde_start"], 16) == signing.DISPATCH]
    routes = list(signing.routes(image))
    require(len(arms) == len(routes) == 92, "incomplete branch inventory")
    for index, (arm, route) in enumerate(zip(arms, routes)):
        require(int(arm["index"]) == route[0] == index, "selector")
        tag = 0 if index == 20 else index + 0x86
        buf, objects = named.setup(index, arm["rust_variant"], route[3] == "User", specs, 3)
        for n in range(4 if index else 32):
            flags = n if not index else n | ((index % 8) << 2)
            keys, human, front, expire, broadcaster = [(flags >> b) & 1 for b in range(5)]
            height, tx, deadline = [NUMBERS[(index+n+k) % len(NUMBERS)] for k in (0, 3, 5)]
            native = bytearray(0x148)
            struct.pack_into("<3Q", native, 0, expire, deadline, tag)
            native[0x18:0x100] = buf[:0xe8]
            struct.pack_into("<2Q", native, 0x100, height, tx)
            native[0x110:0x124] = bytes(range(20))
            native[0x124] = front
            native[0x125] = broadcaster
            native[0x126:0x146] = bytes(range(41, 73))
            inner = bytes.fromhex(oracle.wire(tag-0x86, buf, objects, keys, human))
            result = envelope(oracle, BORROWED, native, objects, keys, human)
            other = envelope(oracle, INLINE, native, objects, keys, human)
            require(result == other, ("writers disagree", index, flags, result.hex(), other.hex()))
            require(result[0] == (0x86 if keys else 0x96) and result.count(inner) == 1,
                    ("nested value", index, flags))
            yield index, flags, height, tx, deadline if expire else "-", inner.hex(), result.hex()


def main():
    print(HERE.name, TARGET, flush=True)
    image = signing.model.load_image(expected=TARGET)
    oracle = signing.Oracle(image)
    for start in (BORROWED, INLINE, 0x282f570, 0x22ec540, 0x298c640, 0x2277b70, 0x2bce570, 0x2bcbbf0):
        _, end = image.exact_fde(start)
        print("FDE", hex(start), hex(end))
    rows = list(records(oracle, image))
    require(len(rows) == 396, "envelope count")
    expected = signing.table("index flags height tx_index expires_after action record", rows)
    path = HERE / "records.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(expected)
    require(path.read_text() == expected, "record difference")
    print("PASS 92 action indices, 396 nested values, 792 writer calls",
          hashlib.sha256(expected.encode()).hexdigest())


if __name__ == "__main__":
    main()
