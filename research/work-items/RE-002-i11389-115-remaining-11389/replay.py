"""Offline object comparison for the #115 compact pair writer."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE, ESCAPE = 0x2588530, 1898, 0x25bf330
RUST = ["rustc", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
        "--crate-type=lib", "-Copt-level=3", "-Ccodegen-units=1", "-L", "dependency=."]
CRATES = [
    ("serde_core", "1.0.229", "std alloc rc result"),
    ("itoa", "1.0.19", ""),
    ("memchr", "2.8.3", "std alloc"),
    ("zmij", "1.0.23", ""),
    ("serde_json", "1.0.154", "std raw_value unbounded_depth"),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_dependencies():
    # Equivalent to the versioned re-export in serde_core's build.rs.
    Path("private.rs").write_text(
        "#[doc(hidden)] pub mod __private229 { #[doc(hidden)] pub use crate::private::*; }", encoding="utf-8")
    for name, version, features in CRATES:
        crate = ROOT / "src/node-runtime/vendor" / f"{name}-{version}"
        args = RUST + ["--emit=metadata,obj", "--crate-name", name, str(crate / "src/lib.rs")]
        for feature in features.split():
            args += ["--cfg", f'feature="{feature}"']
        if name == "serde_json":
            args += ["-Coverflow-checks=yes", "--cfg", 'fast_arithmetic="64"']
            for dep, _, _ in CRATES[:-1]:
                args += ["--extern", f"{dep}=lib{dep}.rmeta"]
        subprocess.run(args, check=True, env=dict(os.environ, OUT_DIR=str(Path.cwd())))


def build(source):
    Path("probe.rs").write_text(source, encoding="utf-8")
    subprocess.run(RUST + ["-Coverflow-checks=yes", "--extern", "serde_core=libserde_core.rmeta",
                           "--extern", "serde_json=libserde_json.rmeta", "--emit=obj", "probe.rs"],
                   check=True)


def instructions(data, base):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    result = {i.address: i for i in decoder.disasm(data, base)}
    assert sum(i.size for i in result.values()) == len(data)
    return result


def resolve(code, pc, address, callee):
    # Follow the hot path of each switch arm through shared tails.
    ptr = length = None
    for _ in range(16):
        i = code[pc]
        pc += i.size
        if i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip"):
            ptr = address(i)
        elif i.mnemonic == "mov" and i.op_str.startswith("edx, "):
            length = i.operands[1].imm
        elif i.mnemonic == "jmp":
            pc = i.operands[0].imm
        elif i.mnemonic == "call":
            assert callee(i) and ptr is not None and 0 < length <= 11
            return ptr, length, i.address
        else:
            assert i.mnemonic in ("cmp", "je", "mov", "inc", "nop"), i.mnemonic
    raise ValueError("no escape call")


def target(f):
    def read(offset, length):
        f.seek(offset)
        data = f.read(length)
        assert len(data) == length
        return data

    text = ELFFile(f).get_section_by_name(".text")
    assert text["sh_addr"] - text["sh_offset"] == 4096
    record = read(0xd237d0, 80)
    length, cie, delta, extent = struct.unpack_from("<IIiI", record)
    assert (length, cie, 0xd237d8 + delta, extent) == (76, 0x7c8fc, START, SIZE)
    body = read(START - 4096, SIZE)
    print("FDE", record.hex(), "target", SIZE, digest(body))
    caller = 0x2d56d62
    raw = read(caller - 4096, 5)
    assert raw[0] == 232 and caller + 5 + struct.unpack_from("<i", raw, 1)[0] == START
    print("caller", hex(caller), raw.hex())
    code = instructions(body, START)
    for site in (0x2588569, 0x25885fb, 0x2588604, 0x25886a3, 0x2588735,
                 0x2588739, 0x2588740, 0x2588744, 0x2588747, 0x258880f,
                 0x25888a0, 0x25888a9, 0x2588986, 0x258898a, 0x258898d):
        i = code[site]
        print(hex(site), i.bytes.hex(), i.mnemonic, i.op_str)
    for i in code.values():
        if i.mnemonic == "call":
            assert i.operands[0].imm in (ESCAPE, 0x23865f0, 0x231e050)
            print(hex(i.address), i.bytes.hex(), i.op_str)

    def rip(i):
        return i.address + i.size + i.disp

    tables = []
    for site in (0x2588739, 0x258880f):
        base = rip(code[site])
        raw = read(base, 28)
        print("table", hex(base), raw.hex())
        labels = []
        for tag, offset in enumerate(struct.unpack("<7i", raw)):
            ptr, n, call = resolve(code, base + offset, rip, lambda i: i.operands[0].imm == ESCAPE)
            label = read(ptr, n)
            print(tag, hex(base + offset), hex(ptr), n, label.decode(), hex(call))
            labels.append(label)
        tables.append(labels)
    assert tables[0] == tables[1] and len(set(tables[0])) == 7
    return tables[0], read(ESCAPE - 4096, 552)


def section(elf, prefix, name):
    found, = (s for s in elf.iter_sections() if s.name.startswith(prefix) and name in s.name)
    return found


def relocations(elf, sec):
    rel = elf.get_section_by_name(".rela" + sec.name)
    symbols = elf.get_section(rel["sh_link"])
    result = {}
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        dest = sym.name or elf.get_section(sym["st_shndx"]).name
        result[r["r_offset"]] = (r["r_info_type"], dest, sym["st_shndx"],
                                 sym["st_value"] + r["r_addend"])
    return result


def compare(elf, escape):
    writer = section(elf, ".text.", "collect_seq")
    table = section(elf, ".rodata.", "collect_seq")
    helper = section(elf, ".text.", "format_escaped_str_contents")
    body = writer.data()
    print("writer extent mismatch", len(body), digest(body), "vs", SIZE)
    assert len(body) == 1506
    code = instructions(body, 0)
    refs = relocations(elf, writer)
    assert refs[0xb3][:2] == (2, table.name)
    arms = relocations(elf, table)
    assert sorted(arms) == list(range(0, 28, 4))

    def literal(i):
        kind, _, index, offset = refs[i.address + i.disp_offset]
        assert kind == 2
        return elf.get_section(index).data()[offset + 4:]

    def escaped(i):
        kind, dest, _, addend = refs[i.address + i.imm_offset]
        return (kind, dest, addend) == (4, helper.name, -4)

    labels = []
    for slot in sorted(arms):
        kind, dest, _, addend = arms[slot]
        assert (kind, dest) == (2, writer.name)
        entry = addend - slot
        data, n, call = resolve(code, entry, literal, escaped)
        labels.append(data[:n])
        print(slot // 4, hex(entry), n, data[:n].decode(), hex(call))

    built = helper.data()
    assert len(built) == len(escape)
    mask = set()
    for off, (kind, dest, _, addend) in relocations(elf, helper).items():
        assert kind in (4, 9) and addend == -4
        mask.update(range(off, off + 4))
        print("escape relocation", hex(off), kind, dest.split("17h")[0], escape[off:off+4].hex())
    diffs = {i for i, pair in enumerate(zip(built, escape)) if pair[0] != pair[1]}
    print("escape", digest(built), digest(escape), "raw equal", len(built)-len(diffs),
          "unmasked equal", len(built)-len(mask), "unmasked differences", sorted(diffs-mask))
    assert len(mask) == 40 and not diffs-mask
    return body, labels


def main():
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    print("RE-002 #11389 node #115", SHA, version)
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
        labels, escape = target(f)
    build_dependencies()
    source = (HERE / "probe.rs").read_text(encoding="utf-8")
    build(source.split("pub fn capacity")[0])
    with open("probe.o", "rb") as f:
        elf = ELFFile(f)
        for name in ("collect_seq", "format_escaped_str_contents"):
            data = section(elf, ".text.", name).data()
            print("baseline without capacity", name, len(data), digest(data))
    for bad in (False, True):
        build(source.replace('"hlPerp"', '"hlPERP"') if bad else source)
        with open("probe.o", "rb") as f:
            body, observed = compare(ELFFile(f), escape)
        mismatch = [i for i in range(7) if observed[i] != labels[i]]
        print("mismatched tags", mismatch)
        if bad:
            assert body == original and mismatch == [4]
        else:
            assert not mismatch
            original = body
    print("PASS both target tables agree with Rust. Same-code negative rejected.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        old = Path.cwd()
        try:
            os.chdir(tmp)
            main()
        finally:
            os.chdir(old)
