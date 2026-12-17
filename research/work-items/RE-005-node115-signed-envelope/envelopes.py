"""Signed action envelope writers, input sequences and the signer recovery loop."""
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
BORROWED, INLINE = 0x59230d0, 0x5923510
VEC_REF, VEC_OWNED = 0x52a3940, 0x5283290
COLLECT = 0x3713300
STRIDE = 0x168
ACT, OUT = signing.ACT, signing.OUT
RDI, RSI, RDX = signing.RDI, signing.RSI, signing.RDX
DATA = signing.model.HEAP_BASE + 0x100000
OUTPUT = signing.model.HEAP_BASE + 0x200000
LIMITS = (0, 1, 15, 16, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1)


def signature(n):
    x = (0, 1, 15, 16, 256, 2**255, 2**256-1, int.from_bytes(bytes(range(32)), 'little'))
    return (x[n % 8].to_bytes(32, 'little') + x[(n+3) % 8].to_bytes(32, 'little')
            + bytes([(0, 1, 27, 28, 127, 128, 254, 255)[n % 8]]))


def record(tag, buf, n, options, nonce, deadline):
    native = bytearray(STRIDE)
    struct.pack_into("<3Q", native, 0, (options >> 2) & 1, deadline, tag)
    native[0x18:0x100] = buf[:0xe8]
    native[0x100:0x141] = signature(n)
    native[0x141:0x148] = b"padding"
    struct.pack_into("<QB", native, 0x148, nonce, options & 1)
    native[0x151:0x165] = bytes([3]) * 20
    native[0x165] = (options >> 1) & 1
    return native


def encode(oracle, entry, native, objects, mode, first=0):
    def run(machine, mem):
        mem.put_bytes(DATA, native)
        for ptr, data in objects:
            mem.put_bytes(ptr, data)
        ser, vec = ACT + 0x500, ACT + 0x600
        flags = bytes([0, 0, (mode >> 1) & 1, mode & 1, first])
        mem.put_bytes(vec, struct.pack("<3Q", 0x40000, OUTPUT, 0) + flags)
        mem.put_bytes(ser, struct.pack("<Q", vec) + flags)
        writer = ser if entry in (BORROWED, VEC_REF) else vec
        if entry in (VEC_REF, VEC_OWNED):
            length, rem = divmod(len(native), STRIDE)
            require(rem == 0, "native record length")
            mem.put_bytes(ACT, struct.pack("<3Q", length, DATA, length))
            args = {RDI: OUT, RSI: writer, RDX: ACT}
        else:
            args = {RDI: OUT, RSI: DATA, RDX: writer}
        machine.run(entry, args)
        require(mem.read(OUT, 8) == 0x8000000000000004, "writer status")
        return mem.bytes_at(OUTPUT, mem.read(vec+16, 8))
    return oracle.evaluate(run)


def collect(oracle, native, objects, chain=3, fail=None):
    def run(machine, mem):
        count, rem = divmod(len(native), STRIDE)
        require(rem == 0, "native record length")
        calls = {}

        def recover(cpu):
            index, delta = divmod(cpu.regs[RSI] - DATA, STRIDE)
            require(index < count and delta == 0x100 and index not in calls, "signature address")
            require(mem.bytes_at(cpu.regs[RSI], 65) == native[index*STRIDE+0x100:index*STRIDE+0x141],
                    "signature content")
            calls[index] = mem.bytes_at(cpu.regs[RDX], 32).hex()
            mem.put_bytes(cpu.regs[RDI], bytes([int(index == fail)]) + bytes([index+1])*20)

        machine.slots[0x1536a90] = recover
        mem.put_bytes(DATA, native)
        for ptr, data in objects:
            mem.put_bytes(ptr, data)
        mem.put_bytes(ACT, struct.pack("<3Q", OUTPUT, count, 0))
        mem.put_bytes(ACT+0x40, struct.pack("<3Q", DATA, DATA+len(native), ACT+0x80))
        mem.put_bytes(ACT+0x80, struct.pack("<QB", ACT+0x88, chain))
        machine.run(COLLECT, {RDI: OUT, RSI: ACT, RDX: ACT+0x40})
        require(mem.bytes_at(OUT, 24) == struct.pack("<3Q", OUTPUT, count, count), "result vector")
        records = []
        for i in range(count):
            loc = OUTPUT+i*0x70
            status = mem.read(loc, 2)
            if status == 0x1a2:
                require(i in calls and mem.bytes_at(loc+2, 20) == bytes([i+1])*20, "address order")
            records.append((hex(status), calls.get(i, "-")))
        return records
    return oracle.evaluate(run)


def inputs(image):
    arms = signing.rows(HERE.parent / "RE-010-action-serialize-tag-dispatch-115/arms.tsv")
    arms = [r for r in arms if int(r["fde_start"], 16) == signing.DISPATCH]
    specs, routes = signing.layouts(), list(signing.routes(image))
    require(len(arms) == len(routes) == 92, "incomplete inventory")
    for index, (arm, route) in enumerate(zip(arms, routes)):
        require(int(arm["index"]) == route[0] == index, "selector")
        tag = 0 if index == 20 else index + 0x86
        buf, objects = named.setup(index, arm["rust_variant"], route[3] == "User", specs, 3)
        yield index, tag, buf, objects


def singles(oracle, image):
    for index, tag, buf, objects in inputs(image):
        for options in (range(8) if index in (0, 1, 52, 75, 81) else (0, 7)):
            n = index+options
            deadline = LIMITS[(index + (options & ~2)) % len(LIMITS)]
            native = record(tag, buf, n, options, signing.NONCE, deadline)
            (status, digest), = collect(oracle, native, objects)
            for mode in (range(4) if not options or not index else (1,)):
                inner = bytes.fromhex(oracle.wire(tag-0x86, buf, objects, mode & 1, mode >> 1))
                raw = encode(oracle, BORROWED, native, objects, mode)
                require(encode(oracle, INLINE, native, objects, mode) == raw,
                        ("writer disagreement", index, options, mode))
                require(raw[0] == (0x83 if mode & 1 else 0x93) + options.bit_count()
                        and raw.count(inner) == 1, ("record shape", index, options, mode))
                yield (index, options, mode, deadline, signature(n).hex(), inner.hex(),
                       raw.hex(), status, digest)


def evm(oracle):
    # A borrowed byte slice in the same layout as the typed EVM action.
    ptr = signing.model.HEAP_BASE + 0x180000
    for size in (0, 1, 14, 15, 126, 127, 255, 256, 32766, 32767, 65535, 65536):
        buf = bytearray(512)
        struct.pack_into("<4Q", buf, 0, 0x6403fc0, ptr, size, 0)
        objects = [(ptr, bytes((i*13+7) % 256 for i in range(size)))]
        native = record(0x8e, buf, 3, 0, signing.NONCE, 0)
        body = bytes.fromhex(oracle.wire(8, buf, objects, True, False))
        (status, digest), = collect(oracle, native, objects)
        require(status == "0x1a2", "raw EVM status")
        require(oracle.rig.updates[0] == body + struct.pack(">QB", signing.NONCE, 0),
                "raw EVM signing preimage")
        for mode in range(4):
            wire = bytes.fromhex(oracle.wire(8, buf, objects, mode & 1, mode >> 1))
            result = encode(oracle, BORROWED, native, objects, mode)
            require(encode(oracle, INLINE, native, objects, mode) == result and wire in result,
                    ("EVM writer disagreement", size, mode))
            yield size, mode, len(wire), signing.model.keccak256(wire).hex(), digest


def batches(oracle, image):
    items = {i: (tag, buf, objects) for i, tag, buf, objects in inputs(image)}
    values = []
    for n in range(17):
        index = (0, 62, 81, 5, 61, 72, 35, 18)[n % 8]
        tag, buf, objects = items[index]
        require(not objects, "unexpected allocation")
        # Include a low expiry, guard failures, a failed curve call and later successes.
        nonce = signing.NONCE if n == 10 else LIMITS[n % len(LIMITS)]
        values.append(record(tag, buf, n, n % 8, nonce, LIMITS[(n+5) % len(LIMITS)]))
    # The first trial also mismatched the nonce on the expired action.
    # Isolate the expiry check after confirming which error wins.
    original = collect(oracle, b"".join(values[:8]), [], fail=3)
    require(original[4] == ("0x60", "-"), "nonce must precede expiry")
    struct.pack_into("<Q", values[4], 0x148, signing.NONCE)
    for count in (0, 1, 2, 3, 8, 15, 16, 17):
        native = b"".join(values[:count])
        results = collect(oracle, native, [], fail=3)
        if count >= 8:
            require([r[0] for r in results[1:5]] == ["0x15", "0x60", "0x7e", "0x90"],
                    ("result order", results))
            require(results[5][0] == "0x1a2", "early stop after error")
        for mode in (0, 1):
            outputs = [encode(oracle, entry, native, [], mode, first)
                       for entry in (VEC_REF, VEC_OWNED) for first in (0, 1)]
            require(len(set(outputs)) == 1, ("sequence disagreement", mode, count))
            prefix = bytes([0x90+count]) if count < 16 else struct.pack(">BH", 0xdc, count)
            require(outputs[0] == prefix+b"".join(encode(oracle, BORROWED, value, [], mode)
                                                for value in values[:count]), "batch boundary")
            yield (count, mode, ",".join(x for x, _ in results),
                   ",".join(x for _, x in results), outputs[0].hex())


def save(file, columns, rows):
    raw = signing.table(columns, rows)
    path = HERE / file
    if sys.argv[1:] == ["--write"]:
        path.write_text(raw)
    require(path.read_text() == raw, file)
    print(file, len(raw.splitlines())-1, hashlib.sha256(raw.encode()).hexdigest(), flush=True)


def main():
    print(HERE.name, TARGET, flush=True)
    image = signing.model.load_image(expected=TARGET)
    oracle = signing.Oracle(image)
    for addr in (BORROWED, INLINE, VEC_REF, VEC_OWNED, COLLECT, 0x53d7120, 0x53d72b0,
                 0x4d84400, 0x4d86d80, 0x59d83a0, 0x59d92b0, 0x36c2050, 0x29aabd0, 0x226b6b0):
        print("FDE", hex(addr), hex(image.exact_fde(addr)[1]))
    save("evm.tsv", "size mode length keccak256 digest", evm(oracle))
    save("batches.tsv", "count mode status digest wire", batches(oracle, image))
    samples = list(singles(oracle, image))
    require(len(samples) == 511, "incomplete envelope probes")
    by_option = {(i, opts): (status, digest)
                 for i, opts, mode, _, _, _, _, status, digest in samples if mode == 1}
    require(len(by_option) == 214, "missing named record")
    for index in (0, 1, 52, 75, 81):
        for option in (0, 1, 4, 5):
            require(by_option[index, option] == by_option[index, option+2],
                    ("frontend changed recovery", index, option))
    save("envelopes.tsv", "index options mode expiry signature action wire status digest", samples)


if __name__ == "__main__":
    main()
