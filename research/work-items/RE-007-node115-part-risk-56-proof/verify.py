"""Static target comparison. Run from the checkout root with python3 -B."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-risk-leverage-default/src")
RUST = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "-O",
        "-Cembed-bitcode=yes", "--edition=2021", "-Coverflow-checks=yes"]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
P, R, D = "is_default", "retain_mut", "default_leverage"
# ELF relocation offset, type, symbol fragment, independently checked destination
FIELDS = {
    R: [(142, 4, P, 0x448b970), (347, 4, P, 0x448b970),
        (650, 2, "anon", 0x457ee0), (657, 2, "anon", 0x648f380),
        (668, 9, "panicking5panic", 0x64df730)],
    P: [(40, 4, D, 0x420adb0)],
    D: [(94, 9, "tables6lookup", 0x64e6dc0), (399, 2, "anon", 0x64768a8),
        (405, 9, "unwrap_failed", 0x64df830)],
}
START = {R: 0x454f450, P: 0x448b970, D: 0x420adb0}
GOT = {0x64df730: 0x1680e60, 0x64df830: 0x1680c10, 0x64e6dc0: 0x3c43150}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def build(out):
    subprocess.run(RUST + ["-Ccodegen-units=1", "--crate-type", "rlib",
                           SRC/"tables.rs", "--out-dir", out], check=True)
    code = [SRC/"connected.rs", "--extern", f"tables={out}/libtables.rlib"]
    subprocess.run(RUST + ["--cfg", "probe", "-Ccodegen-units=3", "-Clto=thin",
                           "--crate-type", "bin", "-Csave-temps", "-Clinker=true",
                           "--out-dir", out] + code, check=True)
    subprocess.run(RUST + ["--test", "-o", out/"cases"] + code, check=True)
    result = subprocess.check_output([out/"cases", "--test-threads=1"], text=True)
    check("3 passed" in result, "case count")
    print(result.split("finished in")[0].strip())
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(out.glob("connected.connected*.rcgu.o"))]


def cfi(data):
    size = int.from_bytes(data[:4], "little") + 4
    check(17 <= size <= len(data) and data[16] == 0, "FDE augmentation")
    return data[17:size].rstrip(b"\0")


def relocations(elf, idx):
    rel, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
    for r in rel.iter_relocations():
        sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], sym, r["r_addend"]


def section_bytes(elf, sym):
    return elf.get_section(sym["st_shndx"]).data()[sym["st_value"]:]


def source_location(elf, symbol):
    data = section_bytes(elf, symbol)
    _, size, line, col = struct.unpack_from("<QQII", data)
    ptr, = [(s, a) for i, k, s, a in relocations(elf, symbol["st_shndx"])
            if i == symbol["st_value"] and k == 1]
    path = section_bytes(elf, ptr[0])[ptr[1]:][:size]
    return path, line, col


def va(a, size):
    i = next(node.address_offsets(a, size))
    return image[i:i+size]


def flow(a, body):
    ins = list(MD.disasm(body, a))
    check(sum(i.size for i in ins) == len(body), "decode")
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts, "branch")
    return ins


def peer(start, site, dest):
    ins = flow(start, va(start, fdes[start]["end"] - start))
    call, = [i for i in ins if i.address == site and i.mnemonic == "call"]
    check(call.operands[0].imm == dest, "peer")
    print(f"peer {site:#x} {call.bytes.hex()} call {dest:#x}")


def compare(name, target, body, symbols, verbose=True):
    addr = START[name]
    ins = flow(addr, target)
    differing = [j for j, (x, y) in enumerate(zip(body, target)) if x != y]
    check(len(body) == len(target), "extent")
    covered = set()
    calls = set()
    for off, kind, label, dest in FIELDS[name]:
        i, = [i for i in ins if i.address + i.size == addr + off + 4]
        if kind == 4:
            check(i.mnemonic == "call" and i.imm_size == 4, "direct")
            calls.add(i.address)
            # Infer destinations without reading the call being compared.
            placement = symbols[label]
            check(placement == dest and struct.unpack_from("<i", target, off)[0]
                  == placement - 4 - (addr + off), "redirect")
        else:
            check(i.disp_size == 4 and i.address + i.size + i.disp == dest, "rip")
            if kind == 9:
                calls.add(i.address)
                check(i.mnemonic == "call" and dyn[dest] == GOT[dest] in fdes, "GOT")
            else:
                check(i.mnemonic == "lea", "data")
        covered.update(range(off, off+4))
        if verbose:
            print(f" +{off} { {2:'PC32',4:'PLT32',9:'GOTPCREL'}[kind]} {label} A=-4"
                  f" | {i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str} -> {dest:#x}"
                  + (f" => {GOT[dest]:#x}" if kind == 9 else ""))
    check(calls == {i.address for i in ins if i.mnemonic == "call"}, "calls")
    check(set(differing) <= covered, "non-relocation")
    if verbose:
        print("raw", len(body)-len(differing), "/", len(body), "diff", differing,
              "outside RELA", len(body)-len(covered))


def verify(objects):
    defs = {}
    for elf in objects:
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                for name in START:
                    if name in s.name:
                        check(name not in defs, "ambiguous definition")
                        defs[name] = elf, s
    text = node.get_section_by_name(".text")
    lo, hi = text["sh_addr"], text["sh_addr"] + text["sh_size"]
    placements = {}
    samples = {}
    for name, (elf, s) in defs.items():
        idx = s["st_shndx"]
        body = section_bytes(elf, s)[:s["st_size"]]
        a = START[name]
        f = fdes[a]
        target = va(a, f["end"] - a)
        # Require a complete match outside all nine RELA fields before using the FDE as a placement.
        mask = {j for o, *_ in FIELDS[name] for j in range(o, o+4)}
        candidates = [x for x, row in fdes.items() if lo <= x and row["end"] <= hi
                      and row["end"] - x == len(body)]
        matches = [x for x in candidates if all(i in mask or b == t
                   for i, (b, t) in enumerate(zip(body, va(x, len(body)))))]
        check(matches == [a], "unique placement")
        placements[name], = matches
        print(name, "same-length text starts", len(candidates), "unique", hex(matches[0]))
        samples[name] = body, target
        eh = elf.get_section_index(".eh_frame")
        pos, = [o-8 for o, k, sym, add in relocations(elf, eh)
                if k == 2 and sym["st_shndx"] == idx and add == s["st_value"]]
        raw = elf.get_section(eh).data()[pos:]
        check(struct.unpack_from("<I", raw, 12)[0] == len(body) and f["lsda"] is None
              and cfi(raw) == cfi(va(f["fde"], 256)), "CFI")
        print(f"{name} {a:#x}..{f['end']:#x} FDE {f['fde']:#x} CFI {cfi(raw).hex()}")
        print("object", body.hex())
        print("target", target.hex())
        rows = list(relocations(elf, idx))
        check(len(rows) == len(FIELDS[name]), "RELA count")
        for (off, kind, sym, add), (o, k, label, dest) in zip(rows, FIELDS[name]):
            symbol = sym.name or elf.get_section(sym["st_shndx"]).name
            check((off, kind, add) == (o, k, -4) and label in symbol, "RELA")
            if kind == 4:
                check(symbol.removeprefix(".text.") == defs[label][1].name, "callee symbol")
            elif dest == 0x457ee0:
                check(section_bytes(elf, sym)[:32] == va(dest, 32), "assert text")
                print("message", va(dest, 32))
            elif kind == 2:
                src = source_location(elf, sym)
                size, line, col = struct.unpack("<QII", va(dest+8, 16))
                loc = va(dyn[dest], size), line, col
                if name == R:
                    suffix = b"library/alloc/src/collections/vec_deque/mod.rs"
                    check(src[0].endswith(suffix) and loc[0].endswith(suffix) and src[1:] == loc[1:], "std Location")
                    print("Location suffix", suffix, src[1:], "target", loc)
                else:
                    print("Location", src, "target", loc)
                    check(loc == (b"l1/src/perp_meta.rs", 163, 38) and src != loc, "lookup Location")
    for name in START:
        body, target = samples[name]
        compare(name, target, body, placements)
        if name == P:
            for i in flow(START[name], target):
                if i.mnemonic in ("or", "cmp", "jne", "mov"):
                    print(f" {i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    body, target = samples[P]
    for offset, xor, why in [(40, 1, "redirect"), (3, 8, "non-relocation")]:
        bad = bytearray(target)
        bad[offset] ^= xor
        try:
            compare(P, bytes(bad), body, placements, False)
        except ValueError as e:
            check(str(e) == why, "wrong rejection")
            print("rejected", why, f"+{offset}: {target[offset]:02x}->{bad[offset]:02x}")
        else:
            raise ValueError("accepted mutation")


if __name__ == "__main__":
    image = Path("artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(image).hexdigest() == SHA, "node digest")
    print(SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(RUST[:2]+["--version"], text=True).strip())
    for path in sorted(SRC.glob("*.rs")):
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path)
    node = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in eh_frame_records(image)[1]}
    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data()) if k == 8}
    peer(0x3cea900, 0x3cea9a2, START[R])
    peer(0x38789d0, 0x3878ab4, START[D])
    for start, sites in [(0x3c43150, [0x3c4315d, 0x3c43160, 0x3c43162, 0x3c43191]),
                         (START[D], [0x420add7, 0x420ade1, 0x420adfb, 0x420adff,
                                     0x420ae2a, 0x420aeae, 0x420aeba, 0x420aee1,
                                     0x420aee4, 0x420aeeb, 0x420aef1, 0x420aef6])]:
        ins = flow(start, va(start, fdes[start]["end"] - start))
        for site in sites:
            i, = [i for i in ins if i.address == site]
            print(f"{site:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        verify(build(Path(tmp)))
    print("PASS 3 connected FDEs, 1138/1138 outside RELA, 3 internal PLT32 edges")
