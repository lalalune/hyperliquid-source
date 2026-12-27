"""RE-012 #3927. Decode only pinned FDEs. No target execution."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import capstone as cs

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
ELF = Path("artifacts/node/115/hl-node")
EXTENTS = {
    0x4fcb590: 2248, 0x4f122c0: 2613, 0x5a6e1e0: 9334, 0x51c9a70: 573,
    0x4e3d2c0: 477, 0x50e6e50: 388, 0x51c9fd0: 408,
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_at(f, pos, size):
    f.seek(pos)
    data = f.read(size)
    require(len(data) == size, "short read")
    return data


def decode(f, start, size):
    # #115 .eh_frame_hdr datarel/sdata4 table and pcrel/sdata4 initial PC.
    h = 0xb9ea40
    version, count = unpack_from("<I4xI", read_at(f, h, 12))
    require(version == 0x3b031b01, "header")
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        pc, rel = unpack_from("<ii", read_at(f, h + 12 + 8*mid, 8))
        if h + pc == start:
            break
        if h + pc < start:
            lo = mid + 1
        else:
            hi = mid
    else:
        raise ValueError("missing FDE")
    entry = h + rel
    pc, length = unpack_from("<iI", read_at(f, entry + 8, 8))
    require((entry + 8 + pc, length) == (start, size), "FDE range")
    body = read_at(f, start - 0x1000, length)
    rows = list(MD.disasm(body, start))
    require(sum(i.size for i in rows) == length, "decode")
    print(f"FDE {entry:x} {start:x}..{start+size:x} {sha256(body).hexdigest()}")
    return {i.address: i for i in rows}


def rip(i, op):
    mem = i.operands[op].mem
    require(i.reg_name(mem.base) == "rip", "RIP")
    return i.address + i.size + mem.disp


def check(rows, f):
    def expect(pc, operand):
        require(rows[pc].op_str == operand, hex(pc))

    expect(0x4f1234c, "0x4fcb590")
    expect(0x4f12b02, "0x4fcb590")
    expect(0x5a6ea10, "0x4f122c0")
    expect(0x5a6e96e, "rbp, [rsp + 0x60]")
    expect(0x5a6ea50, "rax, [rsp + 0x88]")
    expect(0x5a6f99e, "rsi, [rsp + 0x550]")
    expect(0x5a6f9a6, "edx, 1")
    slot = rip(rows[0x5a6f9ab], 0)
    rela = unpack_from("<QQQ", read_at(f, 0x1596d8, 24))
    require(rela == (slot, 8, 0x51c9a70), "sampler binding")
    expect(0x51c9c63, "0x4e3d2c0")
    expect(0x4e3d3fc, "0x50e6e50")
    expect(0x50e6e9e, "0x51c9fd0")
    fields = [
        (0x4fcb8a3, 0x4fcb8e8, 0x4fcb92f, 0x51ca018, 0x51ca007, 0x51ca013),
        (0x4fcb8a7, 0x4fcb874, 0x4fcb934, 0x51ca034, 0x51ca038, 0x51ca044),
        (0x4fcb8c8, 0x4fcb902, 0x4fcb93c, 0x51ca062, 0x51ca066, 0x51ca072),
    ]
    result = []
    for load, alternate, store, value, label, length in fields:
        source = rows[load].operands[1].mem.disp
        require(rows[alternate].operands[1].mem.disp == source, "record offset")
        require(rows[load].operands[0].reg == rows[store].operands[1].reg, "store register")
        output = rows[store].operands[0].mem.disp - 0x50
        record = 0 if rows[value].mnemonic == "mov" else rows[value].operands[1].mem.disp
        require(output == 0x28 + record, "descriptor position")
        key = read_at(f, rip(rows[label], 1), rows[length].operands[1].imm).decode("ascii")
        result.append((source, output, record, key))
    require(result == [(24, 40, 0, "hardfork_version"), (40, 48, 8, "height"),
                       (14808, 56, 16, "evm_block_num")], "key map")
    return result


def main():
    with ELF.open("rb") as f:
        digest = sha256()
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
        require(digest.hexdigest() == SHA, "digest")
        print("RE-012 #3927 node115", SHA, "capstone", cs.__version__)
        rows = {}
        for start, size in EXTENTS.items():
            rows.update(decode(f, start, size))
        # Retain exact instruction witnesses for manual register/copy review.
        for first, last in [
            (0x4fcb5a4,0x4fcb5ac), (0x4fcb86d,0x4fcb962), (0x4fcba20,0x4fcbaec),
            (0x4fcbb80,0x4fcbbb7), (0x4f122d4,0x4f122e3), (0x4f12346,0x4f12351),
            (0x4f123aa,0x4f123aa), (0x4f1288e,0x4f1288e), (0x4f12a0a,0x4f12a0a),
            (0x4f12afb,0x4f12b14), (0x5a6e96e,0x5a6e976), (0x5a6e9f6,0x5a6ea77),
            (0x5a6f996,0x5a6f9ab), (0x51c9a7e,0x51c9ae0), (0x51c9c18,0x51c9c63),
            (0x4e3d2d1,0x4e3d2d1), (0x4e3d3f9,0x4e3d3fc), (0x50e6e5b,0x50e6e5b),
            (0x50e6e9b,0x50e6e9e), (0x51c9fd9,0x51c9fd9), (0x51ca007,0x51ca0a5),
        ]:
            while first <= last:
                i = rows[first]
                print(f"{first:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
                first += i.size
        print("record -> Outcome -> latency record -> key")
        for src, out, rec, key in check(rows, f):
            print(f"{src:#x} {out:#x} {rec:#x} {key}")
        for pc, reason in [(0x4fcb8a7, "record offset"), (0x4fcb93c, "descriptor position"),
                           (0x5a6ea50, "0x5a6ea50"), (0x5a6f9ab, "sampler binding"),
                           (0x51ca062, "descriptor position")]:
            data = bytearray(rows[pc].bytes)
            data[rows[pc].disp_offset] ^= 8
            try:
                check({**rows, pc: next(MD.disasm(bytes(data), pc))}, f)
            except ValueError as error:
                require(str(error) == reason, "wrong rejection")
                print(f"rejected {pc:x} displacement xor 8 ({reason})")
            else:
                raise ValueError("accepted mutation")


if __name__ == "__main__":
    main()
