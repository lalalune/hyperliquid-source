"""Static #115 caller and compiler location comparison. Run from repository root."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_OP_IMM
import elftools
from elftools.elf.elffile import ELFFile

NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    "0.3.17": "6877bb514081ee2a7ff5ef9de3281f14a4dd4bceac4c09388074a6b5df8a139a",
    "0.3.18": "d5848f5a9e8117cf94f2f90faac24a87ff81600ff8628c1e3deaab572e76bfa1",
}
RUST = ["rustc", "+1.95.0", "--crate-type", "lib", "-O", "--cap-lints", "allow"]
# FDE address, start, exclusive end, expected MIME location count
FRAMES = [
    (0x103fe04, 0x1465500, 0x1465857, 5),
    (0x12c5e98, 0x47580a0, 0x475856b, 1),
    (0x12c5ddc, 0x4757250, 0x4757a81, 6),
    (0x12c5e48, 0x4757a90, 0x47580a0, 4),
]
EDGES = {0x1465577: 0x47580a0, 0x475839a: 0x4757250, 0x4758414: 0x4757a90}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def locations(obj, source):
    # Resolve absolute object relocations, including merged string addends.
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rela.data.rel.ro"):
                continue
            data = elf.get_section(sec["sh_info"]).data()
            symbols = elf.get_section(sec["sh_link"])
            for rel in sec.iter_relocations():
                sym = symbols.get_symbol(rel["r_info_sym"])
                if rel["r_info_type"] != 1 or not isinstance(sym["st_shndx"], int):
                    continue
                offset = sym["st_value"] + rel["r_addend"]
                raw = elf.get_section(sym["st_shndx"]).data()
                if raw[offset:offset+len(source)] != source:
                    continue
                length, line, col = struct.unpack_from("<QII", data, rel["r_offset"]+8)
                check(length == len(source), "source length")
                yield source.split(b"/")[-1].decode(), line, col


def build(directory, version, checked):
    name = "mime-" + version
    path = Path(sys.argv[1]) / (name + ".crate")
    check(sha256(path.read_bytes()).hexdigest() == PINS[version], "archive hash")
    src = directory / name / "src"
    src.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path) as archive:
        for file in ("lib.rs", "parse.rs"):
            (src / file).write_bytes(archive.extractfile(name + "/src/" + file).read())
    cmd = RUST + ["-C", "overflow-checks=" + checked]
    lib = directory / "libmime.rlib"
    obj, probe = directory / "mime.o", directory / "access.o"
    subprocess.run(cmd + ["--crate-name", "mime", f"--emit=obj={obj},link={lib}",
                          src / "lib.rs"], check=True)
    subprocess.run(cmd + ["--emit=obj", "--extern", f"mime={lib}", "-o", probe,
                          Path(__file__).with_name("access.rs")], check=True)
    return set(locations(obj, bytes(src / "parse.rs"))) | set(
        locations(probe, bytes(src / "lib.rs")))


def inspect(blob, sections, verbose=False):
    def read(section, va, n):
        base, off, size = sections[section]
        i = va - base
        check(0 <= i <= size-n, "section bounds")
        return blob[off+i:off+i+n]

    rela = sections[".rela.dyn"]
    refs = {slot: val for slot, kind, val in struct.iter_unpack(
        "<QQq", read(".rela.dyn", rela[0], rela[2])) if kind == 8}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result, edges = set(), {}
    for fde, start, end, count in FRAMES:
        length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
        check(length >= 12 and fde+4-back in (0xca6ed8, 0x103d604)
              and fde+8+delta == start and size == end-start, "FDE")
        ins = list(md.disasm(read(".text", start, size), start))
        starts = {i.address for i in ins}
        check(sum(i.size for i in ins) == size, "decode")
        found = []
        for i in ins:
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
                dst = i.operands[0].imm
                check(not start <= dst < end or dst in starts, "branch boundary")
            if i.address in EDGES:
                check(i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM, "call")
                edges[i.address] = i.operands[0].imm
            if i.mnemonic != "lea" or i.operands[1].type != X86_OP_MEM:
                continue
            mem = i.operands[1].mem
            if mem.base != X86_REG_RIP:
                continue
            slot = i.address + i.size + mem.disp
            if slot not in refs:
                continue
            n, line, col = struct.unpack("<QII", read(".data.rel.ro", slot+8, 16))
            if not 24 <= n <= 128:
                continue
            file = "lib.rs" if start == 0x1465500 else "parse.rs"
            if read(".rodata", refs[slot], n).endswith(b"/z_vendor/mime/src/"+file.encode()):
                found.append((file, line, col))
                if verbose:
                    print(f"{i.address:#x} -> {slot:#x} -> {refs[slot]:#x} {file}:{line}:{col}")
        check(len(found) == count, "location count")
        result.update(found)
        if verbose:
            print(f"FDE {fde:#x} [{start:#x},{end:#x}) {len(ins)} instructions")
    check(edges == EDGES, "call destination")
    check(len(result) == 16, "unique locations")
    if verbose:
        for ip, dst in edges.items():
            print(f"call {ip:#x} -> {dst:#x}")
    return result


def main():
    blob = NODE.read_bytes()
    check(sha256(blob).hexdigest() == DIGEST, "node hash")
    print("node #115", DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(RUST[:2]+["-V"], text=True).strip())
    with NODE.open("rb") as stream:
        sections = {s.name: (s["sh_addr"], s["sh_offset"], s["sh_size"])
                    for s in ELFFile(stream).iter_sections()}
    target = inspect(blob, sections, True)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for version, checked, expected in [("0.3.17", "yes", 16), ("0.3.18", "yes", 0),
                                            ("0.3.17", "no", 10)]:
            rows = build(Path(tmp), version, checked)
            hits = len(rows & target)
            print(version, PINS[version], "overflow-checks", checked, "hits", hits, "/16")
            check(hits == expected, "compiler coordinates")
            if hits == 16:
                reference = rows
    # Mutate after authentication so each control exercises the inner proof.
    bad = bytearray(blob)
    for section, va, reason in [(".text", 0x1465578, "call destination"),
                                (".data.rel.ro", 0x6495b78+16, "compiler coordinates")]:
        base, off, _ = sections[section]
        index = off + va - base
        bad[index] ^= 1
        try:
            check(inspect(bad, sections) <= reference, "compiler coordinates")
        except ValueError as exc:
            check(str(exc) == reason, "unexpected failure")
            print(f"rejected bit flip {va:#x}: {exc}")
        else:
            raise ValueError("accepted corrupt input")
        bad[index] ^= 1


if __name__ == "__main__":
    main()
