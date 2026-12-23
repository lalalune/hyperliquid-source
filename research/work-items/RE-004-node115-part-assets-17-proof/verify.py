"""Offline placement of the RE-010 Rust scaler using a separate multiply caller."""
import hashlib
import io
import json
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run with assertions enabled")
HERE = Path(__file__).resolve().parent
WIDE = HERE.parent / "RE-010-node115-exchange-wide"
PART = Path("src/node115-u256-decimal-scale")
VENDOR = Path("src/node115-l1-block-number-precompile")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def run(*args, data=None):
    return subprocess.run(args, check=True, input=data, stdout=subprocess.PIPE).stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, address, size):
    offset, = elf.address_offsets(address, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def frame(elf, va):
    # zR, PC-relative signed 32-bit initial location. Check CIE before use.
    def record(at):
        size, = struct.unpack("<I", read(elf, at, 4))
        return read(elf, at, size + 4)

    fde = record(va)
    back, delta, size = struct.unpack_from("<IiI", fde, 4)
    cie = record(va + 4 - back)
    assert cie[8:17] == bytes.fromhex("017a5200017810011b")
    return va + 8 + delta, size, cie, fde


def decode(data, start):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def peer_product(data, start):
    ins = decode(data, start)
    # 32-byte factor 90, separate output at +30, overflow at +50.
    signature = [
        ("pxor", "xmm0, xmm0"),
        ("movdqu", "xmmword ptr [rsp + 0x10], xmm0"),
        ("mov", "qword ptr [rsp + 0x20], 0"),
        ("mov", "qword ptr [rsp + 8], 0x5a"),
        ("lea", "rdi, [rsp + 0x30]"),
        ("lea", "rsi, [rsp + 0x180]"),
        ("lea", "rdx, [rsp + 8]"),
    ]
    sites = [k for k, i in enumerate(ins) if i.mnemonic == "call"
             and [(x.mnemonic, x.op_str) for x in ins[k-7:k]] == signature
             and ins[k+1].mnemonic == "cmp" and ins[k+2].mnemonic == "jne"
             and ins[k+1].op_str == "byte ptr [rsp + 0x50], 0"]
    if len(sites) != 1:
        raise ValueError("ambiguous or missing peer")
    k, = sites
    for i in ins[k-7:k+3]:
        show(i)
    assert ins[k].operands[0].type == cs.CS_OP_IMM
    return ins[k].operands[0].imm, ins[k-4].address - start + ins[k-4].imm_offset


def registered(name, va):
    rows = json.loads(Path(f"research/byte-windows/{name}.json").read_text())["windows"]
    row, = [r for r in rows if r["start"] == va]
    n = row["end"] - va
    src = row["source"]
    raw = Path(src["path"]).read_bytes()
    if src["encoding"] == "hex":
        raw = bytes.fromhex(raw.decode())
    raw = raw[src["offset"]:src["offset"]+n]
    assert digest(raw) == src["body_sha256"]
    return raw, row


def placements(elf):
    peer, n, *_ = frame(elf, 0xe9e4f8)
    assert (peer, n) == (0x4353990, 1332)
    data = read(elf, peer, n)
    product, index = peer_product(data, peer)
    corrupt = bytearray(data)
    corrupt[index] ^= 1
    try:
        peer_product(bytes(corrupt), peer)
    except ValueError:
        print("peer factor 90 -> 91 rejected")
    else:
        raise AssertionError("accepted corrupt peer")
    assert frame(elf, 0xea561c)[:2] == (product, 1127)
    mul, row = registered("exact-copies", product)
    assert "overflowing multiply" in row["label"]
    ref = row["relocations"]
    fields = json.loads(Path(ref["path"]).read_text())
    for key in ref["pointer"]:
        fields = fields[key]
    mask = {i for r in fields for i in range(r["offset"], r["offset"]+r["width"])}
    actual = read(elf, product, 1127)
    diff = differences(mul, actual)
    assert len(mask) == 12 and set(diff) <= mask
    print(f"multiply {product:#x} registered differences {diff} fields {sorted(mask)}")
    div, size, *_ = frame(elf, 0xcaa004)
    source, row = registered("dep-vendored-crates-05", div)
    assert "div_rem_by_ref" in row["label"] and size == 5874
    assert source == read(elf, div, size)
    print(f"division {div:#x} registered exact {size} sha256 {digest(source)}")
    got = elf.get_section_by_name(".got")
    slots = {}
    for off, info, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if info == 8 and got["sh_addr"] <= off < got["sh_addr"] + got["sh_size"]:
            slots.setdefault(addend, []).append(off)
    slot, = slots[div]
    start, size, cie, fde = frame(elf, 0xe9dae8)
    assert (start, size) == (0x434f910, 453)
    entry, = slots[start]
    print(f"RELATIVE {entry:#x}->{start:#x} {slot:#x}->{div:#x}")
    return start, product, div, slot, cie, fde


def differences(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def build(tmp):
    cargo = ["cargo", "+1.95.0"]
    opts = ["--offline", "--locked", "-j2", "--target-dir", tmp]
    tests = run(*cargo, "test", "-q", "--manifest-path", PART/"Cargo.toml", *opts)
    for line in tests.decode().splitlines():
        if line.startswith("test result"):
            print(line.split("; finished")[0])
    run(*cargo, "build", "-q", "--manifest-path", VENDOR/"Cargo.toml",
        "-p", "ruint@1.21.1", "--release", *opts)
    lib = tmp/"release"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
            "-Coverflow-checks=yes", "-Ccodegen-units=1", "--extern",
            f"ruint={lib}/libruint.rlib", "-L", f"dependency={lib}/deps"]
    run(*rust, "--crate-type=rlib", "--emit=obj,link", WIDE/"wide.rs", "--out-dir", tmp)
    run(*rust, "--extern", f"wide={tmp}/libwide.rlib", WIDE/"compare.rs", "-o", tmp/"compare")
    cases = run(sys.executable, PART/"tests/reference.py").decode().splitlines()
    inputs, expected = [], []
    for case in cases:
        exp, word, _, result = case.split()
        limbs = struct.unpack("<4Q", int(word, 16).to_bytes(32, "little"))
        inputs.append(" ".join([exp, *map(str, limbs)]))
        expected.append("none" if result == "-1" else result)
    assert run(tmp/"compare", data="\n".join(inputs).encode()).decode().splitlines() == expected
    print("probe returns vs part reference", len(cases), "all equal")
    obj = ELFFile(io.BytesIO((tmp/"wide.o").read_bytes()))
    sym = obj.get_section_by_name(".symtab")
    func, = [s for s in sym.iter_symbols() if "7convert" in s.name and s["st_info"]["type"] == "STT_FUNC"]
    sec = obj.get_section(func["st_shndx"])
    assert func["st_size"] == sec.data_size == 453 and func["st_value"] == 0
    rel = obj.get_section_by_name(".rela" + sec.name)
    records = []
    for r in rel.iter_relocations():
        s = sym.get_symbol(r["r_info_sym"])
        helper = obj.get_section(s["st_shndx"])
        name = s.name or helper.name
        records.append((r["r_offset"], r["r_info_type"], r["r_addend"], name, helper.data_size))
        print("RELA offset,type,addend,symbol,section size", *records[-1])
    assert [r[:3] for r in records] == [(227, 4, -4), (369, 9, -4)]
    assert "7product" in records[0][3] and "14div_rem_by_ref" in records[1][3]
    print("compiler hex", sec.data().hex())
    return sec.data()


def link(tmp, start, product, div, base):
    layout = tmp/"layout"
    layout.write_text(f"""SECTIONS {{
 .scale {start:#x} : {{ *(.text.*7convert*) }}
 .multiply {product:#x} : {{ *(.text.*7product*) }}
 .division {div:#x} : {{ *(.text.*14div_rem_by_ref*) }}
 .text 0x5000000 : {{ *(.text*) }}
 .got {base:#x} : {{ *(.got) }}
}}""")
    run("ld", "--no-relax", "--unresolved-symbols=ignore-all", "-T", layout,
        "-o", tmp/"partial", tmp/"wide.o")
    linked = ELFFile(io.BytesIO((tmp/"partial").read_bytes()))
    got = linked.get_section_by_name(".got")
    index, = [i for i, (value,) in enumerate(struct.iter_unpack("<Q", got.data())) if value == div]
    assert got["sh_addr"] == base
    return linked, index * 8


def verify(tmp):
    print(platform.python_version(), cs.__version__, elftools.__version__,
          run("rustc", "+1.95.0", "-V").decode().strip(), run("ld", "-v").decode().strip())
    blob = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(blob) == SHA
    print("node #115", SHA)
    elf = ELFFile(io.BytesIO(blob))
    start, product, div, slot, cie, fde = placements(elf)
    raw = build(tmp)
    prior, _ = registered("fp-assets", start)
    assert raw == prior
    _, offset = link(tmp, start, product, div, 0x6000000)
    base = slot - offset
    linked, check = link(tmp, start, product, div, base)
    assert offset == check
    print(f"ld GOT base {base:#x} division offset {offset:#x}")
    body = linked.get_section_by_name(".scale").data()
    print("linked hex", body.hex())
    # Only now inspect the held-out function body.
    actual = read(elf, start, len(raw))
    print("raw differences", differences(raw, actual), "linked", differences(body, actual))
    assert actual == body
    print("453/453", digest(body))
    table = linked.get_section_by_name(".eh_frame")
    pc, size, generated, record = frame(linked, table["sh_addr"] + len(cie))
    assert (pc, size, generated) == (start, len(body), cie)
    assert record[:4] == fde[:4] and record[12:] == fde[12:]
    print("CIE", cie.hex(), "target FDE", fde.hex(), "linked FDE", record.hex())
    code = decode(actual, start)
    addresses = {i.address for i in code}
    jumps = [i for i in code if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].imm in addresses for i in jumps)
    calls = [i for i in code if i.mnemonic == "call"]
    mul, divide = calls
    assert mul.operands[0].imm == product
    assert divide.address + divide.size + divide.operands[0].mem.disp == slot
    print(len(code), "instructions", len(jumps), "internal branches")
    for i in code:
        if i in calls or i.mnemonic in ("ret", "movabs") or i.address in (0x434fa9e, 0x434f9f7):
            show(i)
    for dp, dg in [(16, 0), (0, 8)]:
        wrong, _ = link(tmp, start, product + dp, div, base + dg)
        diff = differences(wrong.get_section_by_name(".scale").data(), actual)
        assert diff and set(diff) <= set(range(227, 231) if dp else range(369, 373))
        print("shift product/GOT", dp, dg, "rejected at", diff)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="work") as path:
        verify(Path(path))
