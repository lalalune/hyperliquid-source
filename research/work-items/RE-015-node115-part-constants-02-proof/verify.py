"""Offline RE-015 #3909. Predict the RMP link from the separate JSON instantiation."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run with assertions enabled")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
os.chdir(ROOT)
sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = "research/work-items/RE-001-node115-first-party-serialize-census/harness"
TRIPLE = "x86_64-unknown-linux-gnu"
OUT = Path("work/const02")
RMP, JSON, CALLER = 0x22e3810, 0x22e3a20, 0x25d67b0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_rust():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    for name in ("Cargo.toml", "Cargo.lock", "src/main.rs"):
        print(name, digest((Path(HARNESS) / name).read_bytes()))
    subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked",
                    "--release", "--target", TRIPLE, "--target-dir", OUT,
                    "--manifest-path", HARNESS + "/Cargo.toml"],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    found = {}
    for path in sorted((OUT / TRIPLE / "release/deps").glob(
            "hl_node115_serialize_census-*.hl_node115_serialize_census.*cgu.*.rcgu.o")):
        with path.open("rb") as file:
            elf = ELFFile(file)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if not (("SerEnumFam32$GT$9serialize" in sym.name and
                         sym["st_size"] in (519, 311)) or
                        "reserve21do_reserve_and_handle" in sym.name):
                    continue
                sec = elf.get_section(sym["st_shndx"])
                assert sym["st_value"] == 0 and sec.data_size == sym["st_size"]
                rela = elf.get_section_by_name(".rela" + sec.name)
                assert rela["sh_info"] == sym["st_shndx"]
                table = elf.get_section(rela["sh_link"])
                rows = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                         table.get_symbol(r["r_info_sym"]).name)
                        for r in rela.iter_relocations()]
                assert sym.name not in found
                found[sym.name] = (sec.data(), rows)
    return found


def show(name, item):
    code, rows = item
    print(name, len(code), digest(code), code.hex())
    for offset, kind, addend, symbol in rows:
        print("RELA", hex(offset), {2: "PC32", 4: "PLT32", 9: "GOTPCREL"}[kind],
              addend, symbol)


def differences(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def check_shape(item, target):
    code, rows = item
    fields = {i for off, _, _, _ in rows for i in range(off, off + 4)}
    diff = differences(code, target)
    assert set(diff) <= fields
    print("raw differences", diff, "RELA bytes", len(fields))
    return diff


def decode(code, va):
    ins = {i.address: i for i in md.disasm(code, va)}
    assert sum(i.size for i in ins.values()) == len(code)
    print("FDE", hex(va), len(code), "instructions", len(ins))
    return ins


def reachable(ins, start):
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(pc + i.size)
    return seen


def direct(i):
    assert i.mnemonic == "call" and i.size == 5 and i.bytes[0] == 0xe8
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return i.operands[0].imm


def predict(code, rows, helper):
    # S + A - P. Build an expected byte stream without reading the measured FDE.
    chunks, pos = [], 0
    for off, kind, addend, symbol in sorted(rows):
        assert kind == 4 and addend == -4 and code[off-1] == 0xe8
        assert pos <= off and code[off:off+4] == bytes(4)
        chunks.extend((code[pos:off], struct.pack("<i", helper + addend - (RMP + off))))
        pos = off + 4
    return b"".join(chunks) + code[pos:]


def compare(expected, actual):
    if expected != actual:
        raise ValueError("linked bytes differ")


def main():
    path = Path("artifacts/node/115/hl-node")
    data = path.read_bytes()
    assert digest(data) == SHA
    print("node115", SHA)
    with path.open("rb") as file:
        text = ELFFile(file).get_section_by_name(".text")
        base, blob = text["sh_addr"], text.data()
    _, fdes = eh_frame_records(data)

    def body(va, size):
        record, = [r for r in fdes if r["start"] == va]
        assert record["end"] == va + size and base <= va <= base + len(blob) - size
        print(".eh_frame", hex(record["fde"]), hex(va), hex(va + size))
        return blob[va-base:va-base+size]

    objects = compile_rust()

    def serializer(size, suffix):
        name, = [n for n, (code, _) in objects.items()
                 if "SerEnumFam32" in n and n.endswith(suffix) and len(code) == size]
        show(name, objects[name])
        return objects[name]

    rmp, peer = serializer(519, "01e6a161ee8af7b9E"), serializer(311, "2c979aef4e544fbcE")
    code, rows = rmp
    symbol, = {r[3] for r in rows}
    assert len(rows) == 6 and "do_reserve_and_handle" in symbol
    witness = body(JSON, 311)
    assert len(peer[1]) == 8
    check_shape(peer, witness)
    peer_ins = decode(witness, JSON)
    live = reachable(peer_ins, JSON)
    sites = [JSON + off - 1 for off, kind, a, sym in peer[1]
             if (kind, a, sym) == (4, -4, symbol)]
    assert len(set(sites)) == 4 and set(sites) <= live
    helper, = {direct(peer_ins[pc]) for pc in sites}
    reserve = objects[symbol]
    show(symbol, reserve)
    assert len(reserve[1]) == 3
    helper_code = body(helper, 142)
    check_shape(reserve, helper_code)
    for i in decode(helper_code, helper).values():
        if i.mnemonic == "call":
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    expected = predict(code, rows, helper)
    print("prediction", digest(expected), expected.hex())
    actual = body(RMP, 519)
    print("target", digest(actual), actual.hex())
    assert len(check_shape(rmp, actual)) == 18
    compare(expected, actual)
    ins = decode(actual, RMP)
    assert reachable(ins, RMP) == set(ins)
    assert [direct(i) for i in ins.values() if i.mnemonic == "call"] == [helper] * 6
    caller = decode(body(CALLER, 659), CALLER)
    assert 0x25d6860 in reachable(caller, CALLER)
    assert direct(caller[0x25d6860]) == RMP
    print("501/519 -> 519/519 unmasked")
    damaged = bytearray(actual)
    damaged[rows[0][0]] ^= 1
    for label, test, sample in [("corrupt target rel32", expected, damaged),
                                ("wrong helper +16", predict(code, rows, helper + 16), actual)]:
        try:
            compare(test, sample)
        except ValueError:
            print("rejected", label, differences(test, sample))
        else:
            raise AssertionError(label)


if __name__ == "__main__":
    main()
