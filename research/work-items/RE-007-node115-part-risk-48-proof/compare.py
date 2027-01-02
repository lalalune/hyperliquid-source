"""RE-007 #3916. Static node #115 readers and independently compiled predicate."""
import io
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/node115-risk-ntl-value-readers"
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.with_name("RE-007-node115-risk-ntl-value-readers")))
import verify as readers

PRED = 0x421A520
SLOT = 0x64E5AE8
SITES = [0x446BE5D, 0x446BF04, 0x447C453]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def compile_readers(out):
    def run(*args):
        subprocess.run(args, cwd=out, check=True)

    rust = [*readers.RUSTC, *readers.COMMON]
    version = subprocess.check_output([*readers.RUSTC, "--version"], text=True).strip()
    assert version == readers.RUSTC_VERSION
    print(version, "capstone", capstone.__version__)
    run("cargo", "+1.95.0", "build", "-j2", "--locked", "--offline", "--release",
        "--manifest-path", ROOT / "src/l1-shared/Cargo.toml", "--target-dir", out)
    deps = ["-Ldependency=release/deps", "-Ldependency=."]
    shared = ["--extern", "l1_shared=release/libl1_shared.rlib"]
    opaque = ["--extern", "opaque=libopaque.rlib"]
    run(*rust, "--crate-type=rlib", "--crate-name", "boundaries", SRC / "opaque/lib.rs")
    run(*rust, *readers.OPAQUE_FLAGS, *deps, *shared, "--extern", "boundaries=libboundaries.rlib",
        "--emit=obj,link", SRC / "opaque/resolved.rs")
    run(*rust, *readers.THIN_LOCAL_FLAGS, *deps, *opaque, SRC / "main.rs")
    run(*rust, *deps, *shared, *opaque, "--extern", "boundaries=libboundaries.rlib",
        HERE / "check.rs")
    return readers.all_functions(p.read_bytes() for p in sorted(out.glob("recon.recon.*.rcgu.o")))


def decode(target, start):
    size = target.fde_extent(start)
    code = target.read(start, size)
    ins = {i.address: i for i in MD.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    return code, ins


def trace(target, records):
    rela = target.secs[".rela.dyn"]
    rows = struct.iter_unpack("<QQq", target.blob[rela["offset"]:rela["offset"] + rela["size"]])
    assert [(kind, addr) for slot, kind, addr in rows if slot == SLOT] == [(8, PRED)]
    print(f"R_X86_64_RELATIVE {SLOT:#x} -> {PRED:#x}")
    sites = []
    calls = []
    for r in records:
        start = r["start"]
        _, ins = decode(target, start)
        assert r["relocation_qualified"]
        print(f'{start:#x} {r["function"]} raw={r["raw_equal_bytes"]}/{r["bytes"]}',
              f'fields={len(r["relocations"])} residual=0')
        for row in r["relocations"]:
            if "address_predicate" in row["symbol"]:
                assert int(row["resolved"], 16) == SLOT
                sites.append(start + row["offset"] - 2)
        for i in ins.values():
            if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_MEM:
                assert i.operands[0].mem.base == X86_REG_RIP
                if i.address + i.size + i.operands[0].mem.disp == SLOT:
                    calls.append(i.address)
        for va in sorted(ins):
            if va in sites or va in (0x446BE63, 0x446BE65, 0x446BF0A, 0x446BF0C,
                                      0x446BF12, 0x446BE78, 0x446BE86, 0x447C446,
                                      0x447C44A, 0x447C459, 0x447C45B, 0x447C46A,
                                      0x447C474, 0x447C4AF, 0x447C579):
                print(f"{va:x} {ins[va].mnemonic} {ins[va].op_str}")
    assert sites == calls == SITES


def compare_predicate(target, obj):
    code, ins = decode(target, PRED)
    built, rels = readers.pick(readers.functions(obj), "address_predicate")
    assert len(code) == len(built) == 347 and len(rels) == 16
    elf = ELFFile(io.BytesIO(obj))
    symbols = elf.get_section_by_name(".symtab")
    data = target.secs[".rodata"]
    constants = []
    for row in rels:
        off = row["offset"]
        assert (row["kind"], row["addend"]) == (2, -4)
        i = ins[PRED + off - 4]
        assert i.mnemonic == "pcmpeqb" and i.disp_offset == 4 and i.size == 8
        assert i.operands[1].mem.base == X86_REG_RIP
        va = i.address + i.size + i.disp
        pos = va - data["addr"]
        assert 0 <= pos <= data["size"] - 16
        index = pos + data["offset"]
        expected = target.blob[index:index + 16]
        sym, = symbols.get_symbol_by_name(row["symbol"])
        source = elf.get_section(sym["st_shndx"]).data()
        at = sym["st_value"]
        if source[at:at + 16] != expected:
            raise ValueError(f"constant mismatch at {va:#x}")
        constants.append(expected)
        print(f"{i.address:x} pcmpeqb {i.op_str} -> {va:#x} {expected.hex()}")
    result = readers.bp.compare(built, code, readers.strip(rels))
    assert result["relocation_qualified"]
    print(f'predicate raw={result["raw_equal_bytes"]}/347 residual=0 data=256/256')
    keys = []
    for tail, head in zip(constants[::2], constants[1::2]):
        assert tail[4:] == bytes(12)
        keys.append(head + tail[:4])
    assert len(set(keys)) == 8
    assert [i.operands[0].imm for i in ins.values() if i.mnemonic == "je"] == [PRED + 346] * 7
    assert ins[PRED + 346].mnemonic == "ret"
    return b"".join(keys)


def main():
    if not __debug__:
        sys.exit("run without -O")
    target = readers.Target()
    print("RE-007 #3916 part-risk-48 node #115", readers.sha(target.blob), flush=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        funcs = compile_readers(out)
        bodies, records = readers.make_records(readers.load_config(), target, funcs)
        assert bodies == (readers.PACKET / "bodies.bin").read_bytes()
        trace(target, records)
        obj = (out / "opaque.o").read_bytes()
        keys = compare_predicate(target, obj)
        sys.stdout.flush()
        subprocess.run([out / "check"], input=keys, check=True)
        # Change only a referenced data byte, leaving code and relocations intact.
        elf = ELFFile(io.BytesIO(obj))
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(".LCPI0_0")
        offset = elf.get_section(sym["st_shndx"])["sh_offset"] + sym["st_value"]
        bad = bytearray(obj)
        bad[offset] ^= 1
        try:
            compare_predicate(target, bytes(bad))
        except ValueError as err:
            assert str(err) == "constant mismatch at 0x450a00"
            print("corrupt object rejected:", err)
        else:
            raise AssertionError("corrupt object accepted")


if __name__ == "__main__":
    main()
