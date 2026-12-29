"""Check both lock lookup bodies, their TLS key callback, and their panic dependencies."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va, relative_relocations
from tls_lock_id_static import analyze

SOURCE = Path("src/node115-base/src/lock_id/held.rs")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["--edition=2024", "--crate-type=lib", "--crate-name=identity", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "relocation-model=pie", "-C", "codegen-units=1", "--emit=obj"]
# Expected links are ordered by the source ELF relocation offsets, not a byte-scan heuristic.
FUNCTIONS = [
    ("enabled_probe", "identity", "8contains17h", 0x154cd10,
     ["tls", "std_loc", "access", "destroy", "register", "bcmp", "tls", "base_loc", "borrow"]),
    ("supplied_key_probe", "identity", "11contains_in17h", 0x15d3ff0,
     ["bcmp", "base_loc", "borrow", "std_loc", "access"]),
    ("key_callback", "identity", "9call_once17h", 0x154d330, ["tls", "destroy", "register"]),
    ("borrow_panic", "core", "30panic_already_mutably_borrowed", 0x1680ba0,
     ["borrow_fmt", "format", "panic_fmt"]),
    ("access_panic", "std", "18panic_access_error", 0x5c9d1c0, ["access_fmt", "format", "panic_fmt"]),
    ("borrow_display", "core", "11BorrowErrorNtNtB7_3fmt7Display3fmt", 0x168a550, ["format", "formatter_pad"]),
]
GOT = {
    "borrow": ("30panic_already_mutably_borrowed", 0x1680ba0),
    "access": ("18panic_access_error", 0x5c9d1c0),
    "register": ("destructors10linux_like8register", 0x5ca0d20),
    "borrow_fmt": ("11BorrowErrorNtNtB7_3fmt7Display3fmt", 0x168a550),
    "access_fmt": ("11AccessErrorNtNtCsgEmfK2I1SDS_4core3fmt5Debug3fmt", 0x5ca9930),
    "panic_fmt": ("9panic_fmt", 0x1680e80),
    "formatter_pad": ("9Formatter3pad", 0x167fa70),
}
FORMATS = {0x1680ba0: b"\xc0\0", 0x5c9d1c0: b"Hcannot access a Thread Local Storage value during or after destruction: \xc0\0",
           0x168a550: b"RefCell already mutably borrowed"}
STD_PATH = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/thread/local.rs"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Object:
    """Selected ELF64 object symbols and their actual RELA section references."""
    def __init__(self, raw):
        require(raw[16:20] == b"\x01\x00\x3e\x00", "x86-64 ET_REL")
        self.raw = raw
        self.secs = sections(raw)
        self.by_name = {s["name"]: i for i, s in enumerate(self.secs)}
        headers = struct.unpack_from("<Q", raw, 40)[0]
        tab = self.by_name[".symtab"]
        strings = self.section(struct.unpack_from("<I", raw, headers + tab * 64 + 40)[0])
        self.syms = []
        for name, info, _, sec, value, size in struct.iter_unpack("<IBBHQQ", self.section(tab)):
            label = strings[name:strings.index(0, name)].decode()
            self.syms.append((label, info & 15, sec, value, size))

    def section(self, i):
        s = self.secs[i]
        return self.raw[s["offset"]:s["offset"] + s["size"]]

    def symbol_bytes(self, sym):
        _, _, sec, value, size = sym
        return self.section(sec)[value:value + size]

    def function(self, marker):
        sym, = (s for s in self.syms if s[1] == 2 and marker in s[0])
        require(sym[3] == 0 and sym[4] == self.secs[sym[2]]["size"], "whole function section")
        return sym

    def rels(self, sec):
        idx = self.by_name.get(".rela" + self.secs[sec]["name"])
        if idx is None:
            return []
        return [(off, info & 0xffffffff, add, self.syms[info >> 32])
                for off, info, add in struct.iter_unpack("<QQq", self.section(idx))]


def build(out):
    obj = out / "identity.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, str(HERE.relative_to(ROOT) / "source.rs"),
                    "-o", obj], cwd=ROOT, check=True)
    objects = {"identity": Object(obj.read_bytes())}
    provenance = {}
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    for name in ("core", "std"):
        archive, = libdir.glob(f"lib{name}-*.rlib")
        member, = (s for s in subprocess.check_output(["ar", "t", archive], text=True).splitlines()
                   if s.endswith(".rcgu.o"))
        raw = subprocess.check_output(["ar", "p", archive, member])
        objects[name] = Object(raw)
        provenance[name] = dict(archive=archive.name, archive_sha256=sha(archive.read_bytes()),
                                member=member, member_sha256=sha(raw))
    build_dir = out / "cargo"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--manifest-path",
                    "src/node115-base/Cargo.toml", "--target-dir", build_dir, "--lib", "--", "-C",
                    "codegen-units=1", "-C", "overflow-checks=on", "-C", "relocation-model=pie",
                    "--emit=obj"], cwd=ROOT, check=True)
    built, = (build_dir / "release/deps").glob("node115_base-*.o")
    objects["integrated"] = Object(built.read_bytes())
    return objects, provenance


def tls_template(image, obj):
    phoff, = struct.unpack_from("<Q", image, 32)
    entsize, count = struct.unpack_from("<HH", image, 54)
    tls, = (h for n in range(count) if (h := struct.unpack_from("<IIQQQQQQ", image, phoff+n*entsize))[0] == 7)
    _, _, offset, va, _, filesz, memsz, align = tls
    sym, = (s for s in obj.syms if s[1] == 6 and "__RUST_STD_INTERNAL_VAL" in s[0])
    initial = obj.symbol_bytes(sym)
    require(memsz == 0x1180 and memsz % align == 0 and filesz >= len(initial) == 40, "TLS geometry")
    require(initial == image[offset:offset+40] == struct.pack("<5Q", 0, 0, 8, 0, 0), "TLS initial values")
    return dict(va=hex(va), file_offset=hex(offset), file_bytes=filesz, memory_bytes=memsz,
                alignment=align, initial_bytes=initial.hex(), member_offset=0, tpoff=-memsz)


def cfi(image, f, obj, sym):
    sec = obj.by_name[".eh_frame"]
    field, = (off for off, kind, add, owner in obj.rels(sec) if kind == 2 and add == 0
              and owner[2] == sym[2] and owner[3] == 0)
    eh = obj.section(sec)
    at = field - 8
    size, back = struct.unpack_from("<II", eh, at)
    source = eh[at:at+4+size]
    cie_at = at + 4 - back
    csize, = struct.unpack_from("<I", eh, cie_at)
    cie = eh[cie_at:cie_at+csize+4]
    nsize, = struct.unpack("<I", read_va(image, f["fde"], 4))
    native = read_va(image, f["fde"], nsize+4)
    require(read_va(image, f["cie"], len(cie)) == cie, "CIE")
    require(source[12:17] == native[12:17] == struct.pack("<IB", len(obj.symbol_bytes(sym)), 0), "CFI extent")
    # Whole records can have different final DW_CFA_nop padding. Retain both in full.
    common = min(len(source), len(native))
    require(source[17:common] == native[17:common] and not any(source[common:]+native[common:]), "CFI instructions")
    return dict(fde_va=hex(f["fde"]), cie_va=hex(f["cie"]), cie=cie.hex(),
                source_fde=source.hex(), target_fde=native.hex())


def location(image, links, dst, obj, sym, role):
    n, line, col = struct.unpack("<QII", read_va(image, dst+8, 16))
    path = read_va(image, links[dst], n).decode()
    source_desc = obj.section(sym[2])[sym[3]:sym[3]+24]
    size, src_line, src_col = struct.unpack_from("<QII", source_desc, 8)
    off, kind, add, label = next(r for r in obj.rels(sym[2]) if r[0] == sym[3])
    require(kind == 1, "absolute source location pointer")
    start = label[3] + add
    src_path = obj.section(label[2])[start:start+size].decode()
    if role == "base_loc":
        require((path, line, col) == ("base/src/lock_id.rs", 52, 49)
                and src_path.endswith("lock_id/held.rs"), "borrow site")
    else:
        require((path, line, col) == (src_path, src_line, src_col) == (STD_PATH, 479, 25), "Rust TLS site")
    return dict(target_path=path, line=line, column=col, source_path=src_path, source_line=src_line, source_column=src_col)


def bind(image, links, obj, sym, role, start, body, target, off, kind, add, tls):
    name = sym[0] or obj.secs[sym[2]]["name"]
    value, = struct.unpack_from("<i", target, off)
    dst = start + off + 4 + value
    require(add == -4 and body[off:off+4] == bytes(4), "source RELA")
    edge = dict(role=role, source_symbol=name, offset=off)
    if role == "tls":
        require(kind == 22 and "__RUST_STD_INTERNAL_VAL" in name and value == tls["tpoff"], "TLS symbol/offset")
        return dict(edge, tpoff=value)
    edge["operand"] = hex(dst)
    if role in GOT:
        suffix, dest = GOT[role]
        require(kind == 9 and name.endswith(suffix) and links.get(dst) == dest, f"GOT {role}: {name}")
        edge["target"] = hex(dest)
    elif role == "bcmp":
        # The original TLS verifier separately binds this GLOB_DAT to dynsym 11 and its name.
        require(kind == 9 and name == "bcmp" and dst == 0x64df9f8, "byte equality import")
    elif role == "destroy":
        require(kind == 2 and "5eager7destroy" in name and dst == 0x15b6ca0, "TLS destructor")
    elif role == "format":
        literal = FORMATS[start]
        require(kind == 2 and obj.symbol_bytes(sym) == literal == read_va(image, dst, len(literal)), "format data")
        edge["data_hex"] = literal.hex()
    else:
        require(role in ("base_loc", "std_loc") and kind == 2, "Location RELA")
        edge.update(location(image, links, dst, obj, sym, role))
    return edge


def caller_edges(image, frames, links):
    starts = {0x150b4e8:0x64efe60, 0x150b74d:0x64efed0}
    owner = frames[0x150b310]
    dec = Cs(CS_ARCH_X86, CS_MODE_64)
    dec.detail = True
    insns = {i.address:i for i in dec.disasm(read_va(image, owner["start"], owner["end"]-owner["start"]), owner["start"])}
    result = []
    for site, query in starts.items():
        cmp_insn = insns[site-13] if site == 0x150b4e8 else insns[site-9]
        op, imm = cmp_insn.operands
        next_insn = insns[cmp_insn.address + cmp_insn.size]
        require(cmp_insn.mnemonic == "cmp" and op.type == X86_OP_MEM and op.size == 1 and
                op.mem.base == X86_REG_RIP and cmp_insn.address+cmp_insn.size+op.mem.disp == query+32
                and imm.type == X86_OP_IMM and imm.imm == 1 and next_insn.mnemonic == "jne"
                and next_insn.address+next_insn.size == site and next_insn.operands[0].imm > site+14,
                "caller's enabled byte guard")
        for addr, reg, ptr in [(site, "rdi", 0x63fddb8), (site+7, "rsi", query)]:
            i = insns[addr]
            op = i.operands[1]
            require(i.mnemonic == "lea" and i.reg_name(i.operands[0].reg) == reg and op.type == X86_OP_MEM
                    and op.mem.base == X86_REG_RIP and addr+i.size+op.mem.disp == ptr, "supplied key call arguments")
        i = insns[site+14]
        require(i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == 0x15d3ff0
                and links[0x63fddb8] == 0x154d330, "key callback chain")
        result.append(dict(site=hex(i.address), key_slot="0x63fddb8", getter="0x154d330", query=hex(query)))
    return result


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(len(image) == 105896032 and sha(image) == DIGEST, "target identity")
    out.mkdir(parents=True, exist_ok=True)
    # Recheck the two incoming enabled edges and the bcmp dynamic symbol in this image.
    original = analyze(image)
    links = relative_relocations(image)
    _, fdes, _ = fde_extents(image)
    frames = {f["start"]:f for f in fdes if f["section"] == ".text"}
    objects, provenance = build(out)
    tls = tls_template(image, objects["identity"])
    rows, archive = [], bytearray()
    for role, crate, marker, va, roles in FUNCTIONS:
        obj = objects[crate]
        sym = obj.function(marker)
        body = obj.symbol_bytes(sym)
        f = frames[va]
        target = read_va(image, va, f["end"]-va)
        controls, bindings, rels = [], [], []
        for rel, edge in zip(obj.rels(sym[2]), roles, strict=True):
            off, kind, add, label = rel
            record = dict(offset=off, kind=kind, addend=add, width=4)
            if kind == 22:
                record["relaxation"] = "gottpoff-ie-le"
            rels.append(record)
            bindings.append(bind(image, links, obj, label, edge, va, body, target, off, kind, add, tls))
        result = compare(body, target, rels)
        require(result["relocation_qualified"], role)
        if role in ("enabled_probe", "supplied_key_probe"):
            altered = bytearray(target)
            # Change the actual stride of the row step, inside the loop and outside all RELA fields.
            p = target.index(bytes.fromhex("4883c338")) + 3
            altered[p] = 48
            require(compare(body, altered, rels)["non_relocation_difference_offsets"] == [p], "stride control")
            controls.append(dict(change="56-byte step to 48", offset=p))
        if role == "enabled_probe":
            altered = bytearray(target)
            tls_off = rels[0]["offset"]
            altered[tls_off] ^= 8
            require(compare(body, altered, rels)["relocation_qualified"], "masked TLS control")
            try:
                bind(image, links, obj, obj.rels(sym[2])[0][3], "tls", va, body, altered, tls_off, 22, -4, tls)
            except ValueError as exc:
                require(str(exc) == "TLS symbol/offset", "unexpected control failure")
            else:
                raise ValueError("wrong TLS object accepted")
            controls.append(dict(change="TLS operand changed inside accepted mask", offset=tls_off))
        integrated_symbol = None
        if role in ("enabled_probe", "supplied_key_probe"):
            package = objects["integrated"]
            same = package.function("4held" + marker)
            require(package.symbol_bytes(same) == body, "normal crate function bytes")
            for (off, kind, add, label), rec, edge in zip(package.rels(same[2]), rels, roles, strict=True):
                require((off, kind, add) == (rec["offset"], rec["kind"], rec["addend"]), "normal crate RELA")
                bind(image, links, package, label, edge, va, body, target, off, kind, add, tls)
            cfi(image, f, package, same)
            integrated_symbol = same[0]
        rows.append(dict(role=role, crate=crate, symbol=sym[0], start=va, end=f["end"], source_offset=len(archive),
                         source_sha256=sha(body), target_sha256=sha(target), integrated_symbol=integrated_symbol, relocations=rels, bindings=bindings,
                         cfi=cfi(image, f, obj, sym), comparison=result, controls=controls))
        archive.extend(body)
    negatives = []
    for obj, marker, va in [(objects["identity"], "5eager7destroy", 0x15b6ca0),
                            (objects["std"], "destructors10linux_like8register", 0x5ca0d20),
                            (objects["std"], "11AccessErrorNtNtCsgEmfK2I1SDS_4core3fmt5Debug3fmt", 0x5ca9930)]:
        s = obj.function(marker)
        b = obj.symbol_bytes(s)
        t = read_va(image, va, frames[va]["end"]-va)
        require(len(b) != len(t), "unexpected negative extent")
        negatives.append(dict(symbol=s[0], va=hex(va), source_bytes=len(b), target_bytes=len(t),
                              source_hex=b.hex(), target_hex=t.hex()))
    report = dict(target_sha256=DIGEST, compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).splitlines(),
                  source_sha256=sha((ROOT/SOURCE).read_bytes()), flags=FLAGS, libraries=provenance, tls=tls,
                  incoming_supplied=caller_edges(image, frames, links), comparison_import=original["comparison_import"],
                  windows=rows, extent_mismatches=negatives)
    (out/"comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    (out/"bodies.bin").write_bytes(archive)
    for row in rows:
        r = row["comparison"]
        print(f'{row["role"]:18} {row["start"]:#x} {r["raw_equal_bytes"]}/{r["bytes"]} raw; '
              f'{r["equal_non_relocation_bytes"]}/{r["non_relocation_bytes"]} outside RELA')
    print("TLS template:", tls["initial_bytes"], "offset", tls["tpoff"])
    print("Unmatched extents:", [(r["va"], r["source_bytes"], r["target_bytes"]) for r in negatives])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output.resolve())
