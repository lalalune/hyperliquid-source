"""Run only the independent Rust probe. Target analysis is static."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/node115-checked-read32-projection"
TARGET = ROOT / "artifacts/node/115/hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEAF, CALLER = 0x5821430, 0x4e182e0
MAX = 2**64 - 1
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def decode(body, start, count):
    if not body or isinstance(count, bool) or count <= 0:
        raise ValueError("decode requires a non-empty body and positive count")
    ins = list(decoder.disasm(body, start))
    assert len(ins) == count and sum(i.size for i in ins) == len(body)
    by_addr = {i.address: i for i in ins}
    seen, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        i = by_addr[pc]
        seen.add(pc)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(pc + i.size)
    assert seen == set(by_addr)
    return ins


def windows():
    with TARGET.open("rb") as f:
        assert sha256(f.read()).hexdigest() == DIGEST
        print("node115", DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        frame = eh.data()
        base = eh["sh_addr"]
        assert frame[:17].hex() == "1400000000000000017a5200017810011b"
        for va, fde, count in [(LEAF, 0xf9c4a4, 37), (CALLER, 0xf28de4, 31)]:
            length, back, delta, size = struct.unpack_from("<IIiI", frame, fde - base)
            assert length >= 12 and fde + 4 - back == base
            assert fde + 8 + delta == va and size == 115
            offset = va - text["sh_addr"]
            assert 0 <= offset <= text["sh_size"] - size
            f.seek(text["sh_offset"] + offset)
            body = f.read(size)
            ins = decode(body, va, count)
            print(f"FDE {fde:#x} [{va:#x},{va+size:#x}) reachable={count}", sha256(body).hexdigest())
            for i in ins:
                print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
            yield ins


def transfer(ins, memory, bases):
    """Static byte origins through just the two-lane load/store pairs."""
    lanes = {}
    for i in ins:
        assert i.mnemonic in ("movups", "movaps")
        dst, src = i.operands
        load = dst.type == cs.CS_OP_REG
        reg, mem = (dst, src) if load else (src, dst)
        assert mem.size == 16 and mem.type == cs.CS_OP_MEM
        m = mem.mem
        start = bases[i.reg_name(m.base)] + m.disp
        if m.index:
            start += bases[i.reg_name(m.index)] * m.scale
        if load:
            lanes[reg.reg] = [memory[k] for k in range(start, start + 16)]
        else:
            memory.update(enumerate(lanes[reg.reg], start))


def origins(w, error):
    assert w[4].mnemonic == "call" and w[4].operands[0].imm == LEAF
    local = w[3].operands[1].mem.disp
    assert w[5].operands[0].mem.disp == local and w[5].operands[1].imm == 1
    assert w[6].mnemonic == "jne" and w[6].operands[0].imm == w[15].address
    mem = dict(enumerate(range(40), local))
    scratch = w[7].operands[1].mem.disp if error else 0
    dest = w[13 if error else 20].operands[1].imm
    transfer(w[8:12] if error else w[15:19], mem, {"rsp": 0})
    transfer(w[22:26], mem, {"rax": scratch, "rbx": 256, "rdx": dest})
    result = {k - 256: v for k, v in mem.items() if k >= 256}
    first = 8 if error else 1
    if result != {k: k for k in range(first, first + 32)}:
        raise ValueError("caller byte origins differ")
    return result


def compare(l, paths, lines):
    # Unsigned thresholds and write locations from the authenticated disassembly.
    mode_gate = l[1].operands[1].imm
    ceiling = l[4].operands[1].imm & MAX
    charge = l[7].operands[1].imm
    short_max = l[16].operands[1].imm
    err = l[11].operands[0].mem.disp
    missing = l[21].operands[0].mem.disp
    assert [l[i].mnemonic for i in (2, 5, 10, 17)] == ["jne", "ja", "jbe", "ja"]
    payload = dict(enumerate(f"{3*i+7:02x}" for i in range(32)))
    transfer(l[30:34], payload, {"rdx": 0, "rax": 256})
    cases = Counter()
    seen = set()
    for line in lines:
        *nums, actual = line.split()
        mode, initial, limit, n, offset, remaining, count = map(int, nums)
        seen.add((mode, initial, limit, n))
        total = initial
        overflow = mode == mode_gate and initial > ceiling
        if mode == mode_gate and not overflow:
            total += charge
        data = {}
        if overflow or (mode == mode_gate and total > limit):
            route = "overflow" if overflow else "limit"
            data[err] = f"{l[11].operands[1].imm:02x}"
        elif n <= short_max:
            route = "short"
            data[l[20].operands[0].mem.disp] = f"{l[20].operands[1].imm:02x}"
            need = l[18].operands[1].imm - n
            data.update(enumerate((f"{b:02x}" for b in need.to_bytes(8, "little")), missing))
        else:
            route = "success"
            data = {k - 256: v for k, v in payload.items() if k >= 256}
        cases[route] += 1
        error = route != "success"
        step = 0 if error else l[26].operands[1].mem.disp
        assert (offset, remaining, count) == (step, n - step, total), line
        out = ["--"] * 40
        out[0] = "01" if error else "00"
        for dst, src in paths[error].items():
            out[dst] = data.get(src, "??")
        assert actual == "".join(out), line
        if mode == 1 and n == 31 and initial == 0:
            print(route, line)
    assert len(seen) == 1056 and set(cases) == {"overflow", "limit", "short", "success"}
    print("PASS", len(seen), dict(cases))


def main():
    leaf, wrapper = windows()
    paths = [origins(wrapper, flag) for flag in (False, True)]
    # Shift the first error load one byte earlier, preserving instruction and CFG sizes.
    bad = bytearray(b"".join(i.bytes for i in wrapper))
    pos = wrapper[8].address - CALLER + wrapper[8].disp_offset
    assert bad[pos] == 0x30
    bad[pos] -= 1
    try:
        origins(decode(bytes(bad), CALLER, 31), True)
    except ValueError as e:
        assert str(e) == "caller byte origins differ"
        print(f"REJECT {CALLER+pos:#x} 30->2f", e)
    else:
        raise AssertionError("accepted corrupt error load")
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        lib = Path(temp) / "libprojection.rlib"
        exe = Path(temp) / "probe"
        name = "node115_checked_read32_projection"
        subprocess.run(rust + ["--crate-name", name, "--crate-type=rlib",
                               SRC / "lib.rs", "-o", lib], check=True)
        subprocess.run(rust + [HERE / "probe.rs", "--extern", f"{name}={lib}",
                               "-o", exe], check=True)
        compare(leaf, paths, subprocess.check_output([exe], text=True).splitlines())


if __name__ == "__main__":
    main()
