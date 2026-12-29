#!/usr/bin/env python3
"""Interpret selected ClientBlocks replies in both directions, without loading the ELF."""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import BINARY, HEAP_BASE, RAX, RDI, RDX, RSI, Image, Machine

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READ, WRITE = 0x5AAC7C0, 0x5AAA810
HELPERS = {
    0x1628F50, 0x4DE6470, 0x4E04E90, 0x4E055D0, 0x4ECABA0, 0x4ECE880,
    0x4FB65F0, 0x4FB7760, 0x4FBAD90, 0x5659E00, 0x5801CA0, 0x581FEC0,
    0x5821020, 0x5821150, 0x5821250, 0x5821430, 0x5821540, 0x5821F30,
    0x58221E0, 0x5822260, 0x5822490, 0x58225C0, 0x5822700, 0x5822910,
    0x5824340, 0x5824840, 0x5824B60, 0x5824F20, 0x5825E60, 0x58265D0,
    0x5966A30, 0x5967060, 0x59681D0, 0x5968D20, 0x59D5EA0, 0x5AB7F10,
    0x5B2D7C0, 0x5B4C550, 0x5B56E10,
}
SLOTS = {
    0x64DFFF0: 0x1628F50, 0x64E7F70: 0x5822490, 0x64E7F78: 0x5822700,
    0x64E6C38: 0x58225C0, 0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30, 0x64DF598: 0x6355900,
}
MEMCPY = 0x64DF508
OUT, CTX, SRC, REF, DEST = (HEAP_BASE + i for i in (0, 64, 128, 512, 768))


def require(value, msg):
    if not value:
        raise ValueError(msg)


def client(round_number, attached):
    # Single QC, zero votes, no commit proof. Tick one signature limb and the author.
    row = bytearray(73)
    row[0], row[9], row[35] = 9, 0xAB, round_number
    if attached:
        row[-1] = 1
        row.extend(bytes(range(32)) + b"\x03abc")
    return row


def cases():
    # The outer and nested u32 charges precede all child reads.
    for data in ("", "00", "00fb", "00fc01", "00fd", "00fe", "00ff",
                 "0002", "0073", "00fa", "00fb7300", "00fcffffffff",
                 "00fb0200cafebabe", "0001", "000107", "0001fcffffffff",
                 "0000", "0000fb", "0000fc0102", "0000fd0102", "0000fe", "0000ff",
                 "0000fe0000000000000000", "0000ff0000000000000000",
                 "0000fdffffffffffffffff", "000000", "000000aabb", "00fb000000",
                 "00fc0100000003", "000101", "0001053f", "00010601fc00"):
        yield bytes.fromhex(data), 128
    for data, charge in (("0002", 8), ("000107", 12), ("000000", 16),
                         ("0001ff", 12), ("0001010102", 28)):
        for limit in (charge - 1, charge):
            yield bytes.fromhex(data), limit
    for tag in range(7):
        head = bytes([0, 1, tag])
        if tag in (1, 5, 6):
            for fields in ("01fa", "fbfb00fdffffffffffffffff", "fc00000100fbffff"):
                yield head + bytes.fromhex(fields), 28
        else:
            yield head, 12
    for data in ("000001", "000001fe", "000001ff000000000000000000000000"):
        yield bytes.fromhex(data), 500
    for limit in (31, 32):
        yield b"\0\0\1", limit
    for attached in (False, True):
        row = client(17, attached)
        yield b"\0\0\1" + row, 257 if attached else 214
        yield b"\0\0\1" + row + b"\xca\xfe", 1_000_000
    yield b"\0\0\2" + client(17, True) + client(18, False), 1_000_000


def load():
    blob = BINARY.read_bytes()
    require(hashlib.sha256(blob).hexdigest() == DIGEST, "wrong #115 digest")
    image = Image(blob)
    m = Machine(image)
    relative = image.relative()
    require(all(relative[k] == v for k, v in SLOTS.items()), "changed GOT targets")
    require((MEMCPY, 6, 0, 7) in image.relocations(), "changed memcpy slot")
    sym = image.named[".dynsym"]["offset"] + 7 * 24
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", blob, sym)[0]
    require(blob[name:name + 7] == b"memcpy\0", "wrong external")
    m.memory.statics = {**SLOTS, MEMCPY: MEMCPY}
    m.real = HELPERS
    return m


def classify(mem):
    get = lambda offset, width=8: mem.read(OUT + offset, width)
    if get(0) == 3:
        if get(8) == 0:
            return f"clients:{get(32)}", True
        require(get(8) == 1 and get(16) < 7, "invalid server result")
        fields = f":{get(24)}:{get(32)}" if get(16) in (1, 5, 6) else ""
        return f"server:{get(16)}{fields}", True
    require(get(0) == 5, "outside ClientBlocks/error projection")
    tag = get(8, 1)
    if tag == 0:
        return f"short:{get(16)}", False
    if tag == 2:
        return "limit", False
    if tag == 3:
        return f"integer:{get(9, 1)}:{get(10, 1)}", False
    require(tag == 5, "unexpected decode error")
    label = mem.bytes_at(get(16), get(24)).decode("ascii")
    mode, lo, hi = struct.unpack("<QII", mem.bytes_at(get(32), 16))
    require(mode == 0, "expected range")
    return f"variant:{get(12, 4)}:{lo}:{hi}:{label}", False


def observe(m, body, limit):
    mem = m.memory
    mem.reset(0x20000)
    heap = HEAP_BASE + 0x1000

    def alloc(vm):
        nonlocal heap
        require(0 < vm.regs[RDI] <= 0x1000 and heap < HEAP_BASE + 0x20000, "allocation")
        vm.regs[RAX] = heap
        heap += 0x1000

    def alloc_bytes(vm):
        require(vm.regs[RDI] == 1 and vm.regs[RSI] == 3, "byte allocation")
        alloc(vm)

    def release(vm):
        # Only the unfilled one-element Client vector reaches deallocation.
        require(vm.regs[RDI] == HEAP_BASE + 0x1000 and vm.regs[RSI] == 16, "release")
        require(heap == HEAP_BASE + 0x2000, "unexpected owner")

    def copy(vm):
        mem.copy(vm.regs[RDI], vm.regs[RSI], vm.regs[RDX])
        vm.regs[RAX] = vm.regs[RDI]

    m.slots = {0x6355830: alloc, 0x6355900: alloc_bytes, 0x635DE30: release, MEMCPY: copy}
    require(SRC + len(body) < REF, "fixture too large")
    mem.put_bytes(CTX, struct.pack("<5Q", 1, limit, SRC, len(body), 0))
    mem.put_bytes(SRC, body)
    require(m.run(READ, {RDI: OUT, RSI: CTX}) == OUT, "decode return")
    cursor, left, charge = struct.unpack("<3Q", mem.bytes_at(CTX + 16, 24))
    require(cursor + left == SRC + len(body) and cursor >= SRC, "reader cursor")
    result, success = classify(mem)
    encoded = "-"
    if success:
        # Give the writer the reader's original result, via its observed pointer wrapper.
        mem.write(REF, 8, OUT)
        mem.put_bytes(CTX, struct.pack("<5Q", 1, 2048, 512, DEST, 0))
        ret = m.run(WRITE, {RDI: REF + 16, RSI: REF, RDX: CTX})
        require(ret == REF + 16 and mem.read(ret, 8) == 8, "writer return")
        length = mem.read(CTX + 32, 8)
        require(0 < length <= 512, "writer length")
        encoded = mem.bytes_at(DEST, length).hex()
    return f"{body.hex()}\t{limit}\t{charge}\t{left}\t{result}\t{encoded}\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    machine = load()
    vectors = [observe(machine, data, limit) for data, limit in cases()]
    require(len(set(vectors)) == len(vectors), "duplicate vectors")
    records = ["start\tend\tsha256\n"]
    for entry in sorted({READ, WRITE} | HELPERS):
        start, end = machine.image.exact_fde(entry)
        require(start in machine.seen, f"unvisited {start:#x}")
        raw = machine.read_code(start, end - start)
        records.append(f"{start:#x}\t{end:#x}\t{hashlib.sha256(raw).hexdigest()}\n")
    native = ["va\tbytes\n"]
    for pc in sorted(machine.seen):
        if READ <= pc < 0x5AACC22 or WRITE <= pc < 0x5AAAB63:
            length = machine.cache[pc].size
            native.append(f"{pc:#x}\t{machine.read_code(pc, length).hex()}\n")
    for address, size in ((0x93C428, 156), (0x450668, 8), (0x451270, 16),
                          (0x93C560, 17), (0x451738, 8), (0x451C60, 16)):
        native.append(f"{address:#x}\t{machine.memory.bytes_at(address, size).hex()}\n")
    for name, text in (("native.tsv", "".join(native)), ("vectors.tsv", "input\tlimit\tcharged\tleft\tresult\tencoded\n" + "".join(vectors)),
                       ("fdes.tsv", "".join(records))):
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == text, f"drift in {name}")
    writes = sum(not row.endswith("\t-\n") for row in vectors)
    print(f"{DIGEST} readers={len(vectors)} writers={writes} FDE_entries={len(records)-1}")


if __name__ == "__main__":
    main()
