"""Static flat descriptor comparison. Only the independent Rust probe runs."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/node115-stake-count-gate"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(elf, fde, start, end):
    eh = elf.get_section_by_name(".eh_frame")
    text = elf.get_section_by_name(".text")
    # .eh_frame backward CIE pointer and signed PC-relative sdata4 start.
    pos = fde - eh["sh_addr"]
    size, back, delta, length = struct.unpack_from("<IIiI", eh.data(), pos)
    require(size == 80 and fde + 4 - back == 0x103d604
            and fde + 8 + delta == start and start + length == end, "FDE")
    offset = text["sh_offset"] + start - text["sh_addr"]
    elf.stream.seek(offset)
    body = elf.stream.read(length)
    block = {i.address: i for i in MD.disasm(body, start)}
    require(sum(i.size for i in block.values()) == length, "decode gap")
    jumps = [i for i in block.values() if i.group(cs.CS_GRP_JUMP)]
    require(all(i.operands[0].imm in block for i in jumps), "branch boundary")
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {length} bytes",
          len(block), "instructions", len(jumps), "internal jumps")
    return block


def show(block, addresses):
    for a in addresses:
        i = block[a]
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def descriptor(block, start, field):
    # Extract the three header offsets, conditional edges and pointer scales
    # from each flat arm. The two blocks have the same relative layout.
    def at(off):
        return block[start + off]

    offsets = [at(o).operands[1].mem.disp - field for o in (0, 9, 55)]
    require(offsets == [24, 16, 8], "header")
    for off, op, target in [(7, "je", 49), (37, "ja", 55), (47, "jmp", 55)]:
        i = at(off)
        require(i.mnemonic == op and i.operands[0].imm == start + target,
                f"split edge {i.address:x}")
    require(at(18).mnemonic == "cmovae" and at(18).op_str == "rsi, rax",
            "head reduction")
    scales = [(1 + at(o).operands[1].mem.scale) << at(o + 4).operands[1].imm
              for o in (59, 70, 81)]
    require(scales == [96] * 3 and at(92).op_str == "r8d, 2", "stride/tag")
    require([at(o).op_str.split(", ")[1] for o in (102, 107, 112, 117)]
            == ["rsi", "rax", "rcx", "rdx"], "span order")
    return scales


def compare(probe, scales, step):
    # Manual dataflow of SUB/JA and the two end-exclusive pointer pairs.
    # Keep native byte coordinates independent of Rust's chained row slices.
    lines = iter(subprocess.check_output([probe]).splitlines())
    cases = wrapped = exact = 0
    for cap in range(25):
        data = bytes((97 * i + j) % 256 for i in range(cap) for j in range(96))
        for head in range(max(1, cap * 2)):
            for n in range(cap + 1):
                got = next(lines)
                lo = hi = tail = 0
                if n:
                    lo = head - (cap if head >= cap else 0)
                    hi = cap
                    if n > cap - lo:
                        tail = n - (cap - lo)
                        wrapped += 1
                    else:
                        hi = lo + n
                        exact += hi == cap
                for a, b, c in scales:
                    spans = [(lo * a, hi * b), (0, tail * c)]
                    want = b"".join(data[p:p+20] for l, r in spans
                                    for p in range(l, r, step))
                    require(got == want.hex().encode(), (cap, head, n))
                cases += 1
    require(next(lines, None) is None, "extra probe output")
    print(f"{cases} Rust sequences x 2 fields, wrapped={wrapped},",
          f"exact_end={exact}, mismatches=0")


def main():
    print("RE-008 #3926 node115", SHA, "Capstone", cs.__version__)
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "digest")
        elf = ELFFile(f)
        gate = decode(elf, 0x115499c, 0x28aa050, 0x28aa36e)
        collect = decode(elf, 0x10eb954, 0x22bdfa0, 0x22be439)
    for a in (0x28aa136, 0x28aa2a3):
        require(gate[a].mnemonic == "call" and gate[a].operands[0].imm == 0x22bdfa0,
                "collector xref")
    show(gate, [0x28aa06a, 0x28aa070, 0x28aa073, 0x28aa136, 0x28aa1c6,
                0x28aa1c8, 0x28aa1d9, 0x28aa2a3])
    scales = []
    for start, field in [(0x28aa099, 0), (0x28aa206, 32)]:
        show(gate, [start + o for o in (0, 7, 9, 18, 22, 28, 34, 37, 55, 59, 63, 92)])
        scales.append(descriptor(gate, start, field))
    show(collect, [0x22bdfec, 0x22be00b, 0x22be035, 0x22be05b, 0x22be062,
                   0x22be1fb, 0x22be202, 0x22be206, 0x22be21d, 0x22be223,
                   0x22be251, 0x22be25b])
    steps = [collect[a].operands[1].mem.disp for a in (0x22be035, 0x22be223)]
    require(steps == [96, 96], "cursor increments")
    # Replace JA with JB in a private instruction copy, bypassing file hash.
    bad = gate.copy()
    a = 0x28aa0be
    bad[a] = next(MD.disasm(b"\x72" + bytes(gate[a].bytes[1:]), a))
    try:
        descriptor(bad, 0x28aa099, 0)
    except ValueError as err:
        require(str(err) == "split edge 28aa0be", err)
        print("rejected JA -> JB:", err)
    else:
        raise ValueError("corrupt branch accepted")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libnode115_stake_count_gate.rlib"
        probe = Path(tmp) / "probe"
        subprocess.run(rust + ["--crate-name=node115_stake_count_gate", "--crate-type=rlib",
                               SRC / "lib.rs", "-o", lib], check=True)
        subprocess.run(rust + [HERE / "probe.rs", "--extern",
                               f"node115_stake_count_gate={lib}", "-o", probe], check=True)
        compare(probe, scales, steps[0])


if __name__ == "__main__":
    main()
