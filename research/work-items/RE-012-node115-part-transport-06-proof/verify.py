"""Static #115 match extension link replay. Run from repository root."""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
BASE = 0x477e7c0
END = 0x477e941
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "373f5eceeeab7925e0c1098212f2fbc4d416adec9d35051a6ab251e824c1854a"
SUFFIX = b"/lz4_flex/src/block/compress.rs"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def build(tmp):
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    archive = next(p for p in cache.glob("registry/cache/*/lz4_flex-0.11.6.crate")
                   if sha(p.read_bytes()) == CRATE)
    print("lz4_flex 0.11.6", CRATE)
    with tarfile.open(archive) as crate:
        crate.extractall(tmp, filter="data")
    (tmp / "main.rs").write_text("""
fn main() {
    let a = std::env::args().nth(1).unwrap();
    std::hint::black_box(lz4_flex::compress(a.as_bytes()));
    std::hint::black_box(lz4_flex::block::compress_with_dict(a.as_bytes(), a.as_bytes()));
}
""")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=lz4_flex",
                           "--cfg", 'feature="safe-encode"', "--cfg", 'feature="safe-decode"',
                           "--cfg", 'feature="std"', "-Cembed-bitcode=yes",
                           "lz4_flex-0.11.6/src/lib.rs"], cwd=tmp, check=True)
    subprocess.run(rust + ["-Clto=thin", "-Csave-temps", "--extern",
                           "lz4_flex=liblz4_flex.rlib", "main.rs"], cwd=tmp, check=True)
    hits = []
    for path in tmp.glob("main.main.*.rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for sec in obj.iter_sections():
                if sec.name.startswith(".text._ZN8lz4_flex5block8compress16count_same_bytes17h"):
                    hits.append(extract(obj, sec))
    result, = hits
    return result


def extract(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rel["sh_link"])
    fields = []
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        kind = r["r_info_type"]
        require(kind in (2, 9) and r["r_addend"] == -4, "unexpected relocation")
        key = sym.name
        if kind == 2:
            loc = obj.get_section(sym["st_shndx"])
            require(len(loc.data()) == 24 and sym["st_value"] == 0, "Location extent")
            size, line, col = struct.unpack_from("<QII", loc.data(), 8)
            ptr, = obj.get_section_by_name(".rela" + loc.name).iter_relocations()
            require((ptr["r_offset"], ptr["r_info_type"]) == (0, 1), "file pointer")
            file_sym = symbols.get_symbol(ptr["r_info_sym"])
            start = file_sym["st_value"] + ptr["r_addend"]
            name = obj.get_section(file_sym["st_shndx"]).data()[start:start+size]
            require(name.replace(b"lz4_flex-0.11.6", b"/lz4_flex").endswith(SUFFIX), "path")
            key = (line, col)
        fields.append((r["r_offset"], kind, key, r["r_addend"]))
    return sec.data(), sorted(fields)


def locations(elf):
    data = elf.get_section_by_name(".data.rel.ro")
    ro = elf.get_section_by_name(".rodata")
    raw, strings = data.data(), ro.data()
    index = {}
    writers = {}
    for va, info, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if info != 8:
            continue
        writers[va] = addend
        off, pos = va - data["sh_addr"], addend - ro["sh_addr"]
        if 0 <= off <= len(raw)-24 and 0 <= pos < len(strings):
            n, line, col = struct.unpack_from("<QII", raw, off+8)
            if len(SUFFIX) <= n <= len(strings)-pos and strings[pos:pos+n].endswith(SUFFIX):
                index.setdefault((line, col), []).append(va)
    return index, writers


def link(raw, fields, elf):
    prior = PACKET.parent / "RE-002-node115-thinlto-external-slots-link/bindings.json"
    blob = prior.read_bytes()
    require(sha(blob) == "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c", "bindings")
    slots = {name: va for kind, name, va in json.loads(blob)["bindings"] if kind == 9}
    index, writers = locations(elf)
    body = bytearray(raw)
    require([f[1] for f in fields] == [2, 9]*5, "field pairs")
    for kind in (9, 2):
        for offset, typ, key, addend in fields:
            if typ != kind:
                continue
            if kind == 9:
                va = slots[key]
                require(va in writers, "missing GOT writer")
            else:
                va, = index[key]
            require(body[offset:offset+4] == bytes(4), "corrupt compiler field")
            struct.pack_into("<i", body, offset, va + addend - (BASE + offset))
            print(f"+{offset} type={kind} {key} -> {va:#x} relative={writers[va]:#x}")
        if kind == 9:
            partial = bytes(body)
    return partial, bytes(body)


def read_fde(elf, fde, start, end):
    eh = elf.get_section_by_name(".eh_frame")
    elf.stream.seek(eh["sh_offset"] + fde - eh["sh_addr"])
    length, back, pc, size = struct.unpack("<IIiI", elf.stream.read(16))
    require(length >= 12 and fde+4-back == 0xca6ed8 and
            (fde+8+pc, size) == (start, end-start), "FDE")
    text = elf.get_section_by_name(".text")
    elf.stream.seek(text["sh_offset"] + start - text["sh_addr"])
    body = elf.stream.read(size)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(body, start)}
    require(sum(i.size for i in ins.values()) == size, "decode")
    print(f"FDE {fde:#x} {start:#x}..{end:#x} instructions={len(ins)}")
    return body, ins


def check_cfg(ins):
    pending, seen = [BASE], set()
    while pending:
        addr = pending.pop()
        if addr in seen:
            continue
        seen.add(addr)
        i = ins[addr]
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == capstone.CS_OP_IMM, "indirect jump")
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "call"):
            pending.append(addr+i.size)
    require(seen == ins.keys(), "unreachable instructions")
    for i in ins.values():
        if i.mnemonic in ("jb", "call", "tzcnt", "ret") or "rip" in i.op_str:
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def compare(a, b):
    require(a == b, "body mismatch")


def main():
    print(sys.version.split()[0], capstone.__version__, elftools.__version__,
          subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with NODE.open("rb") as stream, tempfile.TemporaryDirectory(dir="work") as tmp:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "node")
        print("node115", DIGEST)
        elf = ELFFile(stream)
        raw, fields = build(Path(tmp))
        require(sha(raw) == "ca63f0313932e436c52386080ef5e82d0a49002f2150926ef299bd079ce00ccd", "compiler")
        partial, linked = link(raw, fields, elf)
        target, ins = read_fde(elf, 0xf00c48, BASE, END)
        check_cfg(ins)
        for fde, lo, hi, site in [(0xf00c94, 0x477e950, 0x477f036, 0x477ebb5),
                                  (0xf00ce4, 0x477f040, 0x477f746, 0x477f2b5)]:
            _, caller = read_fde(elf, fde, lo, hi)
            call = caller[site]
            require(call.mnemonic == "call" and call.operands[0].type == capstone.CS_OP_IMM
                    and call.operands[0].imm == BASE, "xref")
            print(hex(site), call.bytes.hex(), call.mnemonic, call.op_str)
        for name, data in (("object", raw), ("GOT", partial), ("linked", linked)):
            diff = [i for i, (x, y) in enumerate(zip(data, target, strict=True)) if x != y]
            print(name, sha(data), len(data)-len(diff), "/", len(data), "diff", diff)
        compare(linked, target)
        for offset, typ, _, _ in fields:
            if typ == 2:
                bad = bytearray(linked)
                bad[offset] ^= 1
                try:
                    compare(bad, target)
                except ValueError:
                    print("rejected corrupt PC32 at", offset)
                else:
                    raise AssertionError("corruption accepted")
        Path("work/transport06-linked.bin").write_bytes(linked)


if __name__ == "__main__":
    main()
