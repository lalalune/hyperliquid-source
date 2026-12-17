"""Static #115 evidence and generated tests of independently authored Rust."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
crate = Path("src/node115-lz4-dictionary-kernel")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", digest)
for unit in ("src/lib.rs", "src/reseed.rs", "tests/reseed.rs", "Cargo.toml", "Cargo.lock"):
    print(unit, hashlib.sha256((crate / unit).read_bytes()).hexdigest())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ranges = {0x477e7c0: 0x477e941, 0x477e950: 0x477f036,
          0x477f040: 0x477f746, 0x5ab5be0: 0x5ab6cdc}
code = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    frame = elf.get_section_by_name(".eh_frame")
    text = elf.get_section_by_name(".text")
    rel = {slot: dest for slot, kind, dest in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}
    for row in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
        a, b, size, section, record, cie, *_ = row.split()
        start = int(a, 16)
        if start not in ranges:
            continue
        addr = int(record, 16)
        assert frame["sh_addr"] <= addr < frame["sh_addr"] + frame["sh_size"]
        f.seek(next(elf.address_offsets(addr)))
        # These four indexed CIEs/records use pcrel sdata4 for initial location.
        length, back, delta, span = struct.unpack("<IIiI", f.read(16))
        assert length >= 12 and addr + 4 - back == int(cie, 16)
        assert addr + 8 + delta == start and span == int(size)
        assert start + span == ranges[start] == int(b, 16)
        assert section == ".text" and text["sh_addr"] <= start
        assert start + span <= text["sh_addr"] + text["sh_size"]
        f.seek(next(elf.address_offsets(start)))
        body = f.read(span)
        ins = list(md.disasm(body, start))
        assert sum(i.size for i in ins) == span
        code.update((i.address, i) for i in ins)
        print("FDE", record, a, b, span, len(ins), hashlib.sha256(body).hexdigest())
assert ranges.keys() <= code.keys()


def show(i):
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")


def slot(i):
    assert i.mnemonic == "call" and i.reg_name(i.operands[0].mem.base) == "rip"
    return i.address + i.size + i.disp


def require_bounds(i):
    if i.mnemonic != "ja":
        raise ValueError("load end must permit equality")


def inspect(wide):
    driver, caller, first, stop = (
        (0x477f040, 0x5ab5e3f, 0x477f2b5, 0x477f328) if wide else
        (0x477e950, 0x5ab5d26, 0x477ebb5, 0x477ec19))
    show(code[caller])
    cell = slot(code[caller])
    assert rel[cell] == driver
    print("R_X86_64_RELATIVE", hex(cell), "->", hex(driver))
    block = [i for a, i in code.items() if first - 12 <= a < stop]
    for i in block:
        show(i)
    assert code[first].mnemonic == "call" and code[first-11].mnemonic == "lea"
    assert code[first].operands[0].imm == 0x477e7c0
    assert code[first-11].op_str.replace("rdx, ", "") == code[first+5].op_str.split("ptr ")[1]
    jumps = [i for i in block if i.group(capstone.CS_GRP_JUMP)]
    assert [i.mnemonic for i in jumps] == ["jb", "jae", "ja", "jb"]
    for j in jumps:
        dest = j.operands[0].imm
        assert driver <= dest < ranges[driver]
        for _ in range(3):
            i = code[dest]
            if i.mnemonic == "call":
                print(f"{j.address:x} -> {j.op_str} -> call [{slot(i):#x}]")
                break
            assert i.mnemonic in ("lea", "mov")
            dest += i.size
        else:
            raise AssertionError("missing failure edge")
    require_bounds(jumps[2])
    damaged = bytearray(jumps[2].bytes)
    assert damaged[:2] == b"\x0f\x87"
    damaged[1] = 0x83  # ja -> jae, same target
    mutant = next(md.disasm(bytes(damaged), jumps[2].address))
    assert mutant.op_str == jumps[2].op_str and mutant.mnemonic == "jae"
    try:
        require_bounds(mutant)
    except ValueError:
        print("rejected local ja->jae mutation", damaged.hex())
    else:
        raise AssertionError("accepted corrupt branch")
    cmps = [i for i in block if i.mnemonic == "cmp"]
    bias = cmps[0].operands[1].imm
    width = -cmps[1].operands[1].imm
    assert [i.disp for i in block if i.mnemonic == "lea" and "rbp" in i.op_str] == [-bias, width-bias]
    assert cmps[2].op_str == "rsi, r9"
    add, = [i for i in block if i.mnemonic == "add"]
    assert add.disp == 0x98
    multiplier, = [i.operands[-1].imm for i in block if i.mnemonic ==
                   ("movabs" if wide else "imul")]
    shift, = [i.operands[1].imm for i in block if i.mnemonic == "shr"]
    store = block[-1].operands[0]
    assert store.size == store.mem.scale == width // 2
    assert width * 8 - shift == 12
    return bias, width, multiplier, shift, store.size


show(code[0x477e7d1])
show(code[0x477e8e2])
rust = [f'#[path = "{(crate / "src/reseed.rs").resolve()}"] mod reseed;',
        "use reseed::{*, SeedError::*};", "fn main() {"]
maximum = (1 << 64) - 1
for wide in (False, True):
    bias, width, mult, shift, size = inspect(wide)
    name = "large" if wide else "small"
    mask = (1 << (size * 8)) - 1
    cases = [(1, 20, 0), (maximum, 20, 0), (maximum-width+bias, 20, 0),
             (10, 8+width-1, maximum), (10, 8+width, maximum-7),
             (10, 8+width, maximum-8), (10, 8+width, mask-7), (2, width, 0)]
    cases.extend((end, end+6, 37) for end in range(5, 37))
    for end, n, origin in cases:
        src = bytes((i*73+19) % 256 for i in range(n))
        pos = end - bias
        if pos < 0:
            expected = "Err(EndUnderflow)"
        elif pos + width > maximum:
            expected = "Err(LoadEndOverflow)"
        elif pos + width > n:
            expected = "Err(OutsideSource)"
        elif pos + origin > maximum:
            expected = "Err(AbsoluteOverflow)"
        else:
            word = int.from_bytes(src[pos:pos+width], "little")
            bucket = (word * mult >> shift) & 4095
            value = (pos + origin) & mask
            expected = f"Ok({bucket})"
        rust.append(f"{{ let mut table = [12345u{size*8};4096];")
        rust.append(f"assert_eq!({name}_reseed(&mut table,&{list(src)},{end},{origin}), {expected});")
        if expected.startswith("Ok"):
            rust.append(f"assert_eq!(table[{bucket}], {value}); table[{bucket}] = 12345;")
        rust.append("assert_eq!(table, [12345;4096]); }")
        if end not in range(5, 37) or n <= 16:
            print(name, end, n, origin, expected, value if expected.startswith("Ok") else "-")
    print(name, len(cases), "cases")
rust.append("}")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    path = Path(tmp)
    lib = path / "libkernel.rlib"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    subprocess.run(cmd + ["--crate-name=node115_lz4_dictionary_kernel", "--crate-type=rlib",
                          crate/"src/lib.rs", "-o", lib], check=True)
    harness = path / "check.rs"
    harness.write_text("\n".join(rust))
    subprocess.run(cmd + [harness, "--extern", f"node115_lz4_dictionary_kernel={lib}", "-o", path/"check"], check=True)
    subprocess.run([path/"check"], check=True)
print("PASS all result and whole-table checks")
