"""Check only locally built Rust against synthetic inputs in the pinned x86 subset model."""
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-005-node115-action-signing")))
import verify as signing

model, require = signing.model, signing.require
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = signing.ROOT / "work/action-wire-115/rmp-proof"
ACT, OUT = model.ACT, model.OUT
CHILD, SIG = model.HEAP_BASE + 0x180000, model.HEAP_BASE + 0x181000
AGENT, MULTI = 0x36aa9a0, 0x3c267e0
MAX = (1 << 64) - 1


def inputs():
    for j, ix in enumerate((0, 35, 37)):
        for flags in range(4):
            for n, value in enumerate((0, 127, 128, 65535, 1 << 32, (1 << 63)-1, 1 << 63, MAX)):
                yield (ix, value, (value + j) & 0xffffffff, n & 1, (flags + n) % 4,
                       flags >> 1, MAX-value, (0, MAX, signing.NONCE, 128)[n % 4], flags & 1,
                       (0, 1, 2, 15, 16, 3, 1, 0)[n], (0, value, MAX)[j])
    # Keep every other field identical while checking non-boolean option tags.
    for e, v in ((0, 0), (0x101, 0), (0, 2), (0, 0xff), (0xffffffff, 0xff), (1, 1)):
        yield (35, 5, 9, 0, 3, e, 99, 1, v, 1, 0)


def native(row):
    ix, value, asset, buy, chain, e, expiry, nonce, v, count, top = row
    child = struct.pack("<QQIB219x", ix + 0x86, value, asset, buy)
    ctx = struct.pack("<I4xQQB20s3x", e, expiry, nonce, v, b"\x83"*20)
    sigs = b"".join(struct.pack("<8QB7s", i, 0, 0, 0, MAX-i, 0, 0, i, 27+i, b"padding")
                    for i in range(count))
    wrapper = struct.pack("<4Q40s4Q", count, SIG, count, CHILD, bytes(range(21, 61)), value, 0, 0, top)
    suffix = struct.pack(">QB", nonce, v == 1)
    if v == 1:
        suffix += ctx[25:45]
    if e == 1:
        suffix += struct.pack(">BQ", 0, expiry)
    return chain, child, ctx, sigs, wrapper, suffix


def capture(oracle, entry, row, expected):
    chain, child, ctx, sigs, wrapper, suffix = native(row)
    direct = entry == AGENT

    def run(cpu, mem):
        mem.put_bytes(ACT, child if direct else wrapper)
        mem.put_bytes(ACT + 512, ctx)
        mem.put_bytes(CHILD, child)
        mem.put_bytes(SIG, sigs)
        mem.put_bytes(OUT, bytes([0xfe])*88)
        cpu.run(entry, {model.RDI: OUT, model.RSI: ACT, model.RDX: chain, model.RCX: ACT + 512})
        if direct:
            require(mem.read(OUT, 8) == mem.read(OUT+16, 8) == 1, "String")
            require(mem.bytes_at(mem.read(OUT+8, 8), 1) == expected[0].encode()
                    == (b"a" if chain == 3 else b"b"), "source")
            require(mem.read(OUT+56, 32) == 1337, "domain")
        else:
            require(mem.bytes_at(OUT, 32) == wrapper[72:] and mem.read(OUT+72, 1) == chain, "chain")
            require(mem.bytes_at(OUT+64, 8) == ctx[16:24], "nonce")
        body = bytes.fromhex(expected[3 if direct else 4])
        if oracle.rig.fast:
            require(oracle.rig.updates == [body + suffix], ("wire", row, entry, oracle.rig.updates, body))
        digest = mem.bytes_at(OUT + (24 if direct else 32), 32)
        require(digest.hex() == expected[1 if direct else 2], ("hash", row))
        return digest.hex(), signing.hashlib.sha256(body).hexdigest()

    return oracle.evaluate(run)


def main():
    image = model.load_image(expected=TARGET)
    print(HERE.name, TARGET, flush=True)
    for va in (AGENT, MULTI, 0x36b1600, 0x3c27530):
        print("FDE", *map(hex, image.exact_fde(va)))
    cases = list(inputs())
    data = "".join(" ".join(map(str, row))+"\n" for row in cases)
    runs = [subprocess.check_output([BUILD/str(i)/"signing"], input=data, text=True) for i in (1, 2)]
    require(runs[0] == runs[1], "Rust outputs disagree")
    oracle = signing.Oracle(image)
    records, slow = [], 0
    for i, (row, output) in enumerate(zip(cases, runs[0].splitlines(), strict=True)):
        expected = output.split()
        require(len(expected) == 5, "driver output")
        a = capture(oracle, AGENT, row, expected)
        m = capture(oracle, MULTI, row, expected)
        if i % 8 == (i // 8) % 8 or i == len(cases)-1:
            oracle.rig.set_mode(False)
            require(a == capture(oracle, AGENT, row, expected) and m == capture(oracle, MULTI, row, expected),
                    "instruction-mode Keccak")
            slow += 2
            oracle.rig.set_mode(True)
        records.append((*row, expected[0], *a, *m))
    require(len(set(r[11:] for r in records[-6:-1])) == 1 and records[-1][11:] != records[-2][11:],
            "option tags")
    content = signing.table("index value asset buy chain has_expiry expiry nonce has_vault count top "
                            "source direct direct_wire_sha256 outer outer_wire_sha256", records)
    path = HERE/"cases.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(content)
    require(content == path.read_text(), path.name)
    print(len(records), "pairs,", 2*len(records), "wire and hash checks,", slow, "instruction-mode Keccak")
    print(path.name, signing.hashlib.sha256(content.encode()).hexdigest())


if __name__ == "__main__":
    main()
