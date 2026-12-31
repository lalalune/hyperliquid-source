"""Static #3921 response dispatch, exception cleanup and Rust drop comparison."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
         "-C", "codegen-units=16", "-C", "lto=thin", "--emit=obj", "--crate-name",
         "probe", "src/main.rs", "--out-dir", "objects"]
# Index in the response jump table, wrapper, inner serializer and destructor.
TYPES = {
    "Settlement": (48, 0x2EF4DA0, 0x2F16720, 0x2F02240),
    "Question": (49, 0x2EF7DF0, 0x2F16880, 0x2F02350),
    "AuctionReply": (51, 0x2F003B0, 0x2EBA7A0, 0x2F027B0),
    "SpotMeta": (5, 0x2EF5C90, 0x2F190F0, 0x2F02C50),
}
FREE_SLOT = 0x64DF4A0
TREE = 0x2F0CFC0


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, section, va, length):
    sec = elf.get_section_by_name(section)
    pos = va - sec["sh_addr"]
    require(0 <= pos < pos + length <= sec.data_size, section)
    elf.stream.seek(sec["sh_offset"] + pos)
    return elf.stream.read(length)


def resolve(raw, offset, base):
    return base + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def dispatch(elf, fdes):
    """Follow straight-line wrapper calls and pair direct drops via the LSDA."""
    base, table = 0x2F00C30, 0x642598
    desc = fdes[base]
    code = read(elf, ".text", base, desc["end"] - base)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {a: (n, op, args) for a, n, op, args in md.disasm_lite(code, base)}
    require(sum(v[0] for v in ins.values()) == len(code), "incomplete dispatch")
    require(ins[base + 0x30][1:] == ("jmp", "rcx")
            and resolve(code, 0x25, base) == table, "table reference")
    offsets = struct.unpack("<55i", read(elf, ".rodata", table, 220))
    gcc = elf.get_section_by_name(".gcc_except_table")
    lsda = decode_lsda(gcc.data(), desc["lsda"], gcc["sh_addr"])
    require(lsda["header"]["lpstart_encoding"] == 255, "landing pad base")

    def calls(pc, follow=False):
        seen = set()
        while pc in ins and pc not in seen:
            seen.add(pc)
            n, op, args = ins[pc]
            if follow and op == "jmp" and args.startswith("0x"):
                pc = int(args, 16)
                continue
            if op.startswith("j") or op == "ret":
                break
            if op == "call" and args.startswith("0x"):
                yield pc, int(args, 16)
            pc += n

    rows = []
    for index, off in enumerate(offsets):
        start = table + off
        (site, wrapper), *rest = calls(start)
        require(0x2EF4290 <= wrapper <= 0x2F00880 and wrapper in fdes, "wrapper")
        row = dict(index=index, arm=start, call=site, wrapper=wrapper)
        if rest:
            (normal, drop), = rest
            entry, = [r for r in lsda["call_sites"]
                      if 0 <= site - base - r["start_offset"] <= r["byte_length"] - 5]
            pad = base + int(entry["landing_pad"], 16)
            unwind, other = next(calls(pad, follow=True))
            require(drop == other and drop in fdes and entry["action"] == 0, "cleanup")
            row.update(normal=normal, drop=drop, landing=pad, unwind=unwind,
                       length=fdes[drop]["end"] - drop)
        rows.append(row)
    paired = [r for r in rows if "drop" in r]
    print(len(rows), "slots,", len(set(r["wrapper"] for r in rows)), "wrappers,",
          len(paired), "paired direct drops,", sum(r["length"] for r in paired), "bytes")
    return rows


def build(variant=False):
    found = {}
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        path = Path(tmp)
        src = (HERE / "src/main.rs").read_text()
        if variant:
            src = src.replace("repr(u64)", "repr(u32)").replace("BTreeSet<u64>", "Vec<u64>")
            src = src.replace("use std::collections::BTreeSet;", "")
            src = src.replace("Option<[u8; 4]>", "Option<[u8; 5]>")
            src = src.replace("remaining: [u8; 58]", "remaining: [u8; 66]")
        (path / "src").mkdir()
        (path / "src/main.rs").write_text(src)
        subprocess.run(BUILD, cwd=path, check=True)
        for obj in (path / "objects").glob("*.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                for name in TYPES:
                    ty = f"probe..{name}"
                    if name != "SpotMeta":
                        ty = f"core..option..Option$LT${ty}$GT$"
                    if f"drop_in_place$LT${ty}$GT$" not in sym.name:
                        continue
                    if not sym["st_size"]:
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    require(name not in found and section.name == ".text." + sym.name
                            and sym["st_value"] == 0 and sym["st_size"] == section.data_size,
                            "ambiguous or partial drop")
                    rela = elf.get_section_by_name(".rela" + section.name)
                    require(rela["sh_info"] == sym["st_shndx"], "wrong section")
                    entries = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                    addend=r["r_addend"], symbol=table.get_symbol(r["r_info_sym"]).name)
                               for r in rela.iter_relocations()]
                    found[name] = dict(symbol=sym.name, body=section.data().hex(), entries=entries)
    require(found.keys() == TYPES.keys(), "missing drop")
    return found


def compare(name, obj, raw, bindings):
    start = TYPES[name][-1]
    body = bytes.fromhex(obj["body"])
    require(len(body) == len(raw), "extent")
    mask, relocs = set(), []
    expected = {
        "Settlement": [FREE_SLOT] * 9,
        "Question": [FREE_SLOT, FREE_SLOT, TREE],
        "AuctionReply": [FREE_SLOT] * 2,
        "SpotMeta": [FREE_SLOT] * 4,
    }[name]
    for i, (row, target) in enumerate(zip(obj["entries"], expected, strict=True)):
        off, symbol = row["offset"], row["symbol"]
        require(row["addend"] == -4 and row["width"] == 4 and off >= 2
                and off not in mask and body[off:off+4] == bytes(4), "operand")
        mask.update(range(off, off+4))
        if target == FREE_SLOT:
            op = b"\xff\x25" if i == len(expected) - 1 else b"\xff\x15"
            if name == "SpotMeta":
                # Load the function pointer for each loop, then release the backing store.
                op = [b"\x4c\x8b\x2d", b"\xff\x15", b"\x48\x8b\x2d", b"\xff\x25"][i]
            require(row["kind"] == 9 and symbol == "sdallocx" and body[off-len(op):off] == op,
                    "deallocator")
        else:
            require(row["kind"] == 4 and "btree..map..BTreeMap" in symbol
                    and "Drop$GT$4drop17h" in symbol and body[off-1] == 0xE9, "tree drop")
        require(resolve(raw, off, start) == target, "redirected call")
        require(bindings.setdefault(symbol, target) == target
                and len(set(bindings.values())) == len(bindings), "non-bijective binding")
        relocs.append({k: row[k] for k in ("offset", "width", "kind", "addend")})
    diffs = [i for i, (a, b) in enumerate(zip(body, raw)) if a != b]
    require(set(diffs) <= mask, "instruction change")
    return dict(name=name, start=start, end=start+len(body), target_sha256=sha(raw),
                source_body_sha256=sha(body), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs)


def verify(objects):
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "artifact digest")
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    dyn = elf.get_section_by_name(".rela.dyn").data()
    require([(r, a) for p, r, a in struct.iter_unpack("<QQq", dyn) if p == FREE_SLOT]
            == [(8, 0x635DE30)] and TREE in fdes, "helper binding")
    arms = dispatch(elf, fdes)
    paired = [r for r in arms if "drop" in r]
    require(len({r["wrapper"] for r in arms}) == 53 and
            len(paired) == len({r["drop"] for r in paired}) == 34, "dispatch drift")
    # Check the two vector writers and first/loop row calls on these response paths.
    for site, dest in [(0x2F1913B, 0x2EC8EC0), (0x2F19164, 0x2EC4B50),
                       (0x2EC8F9C, 0x2F18FA0), (0x2EC8FE6, 0x2F18FA0),
                       (0x2EC4C2C, 0x2F18C00), (0x2EC4C76, 0x2F18C00),
                       (0x2F0062A, 0x2EAC810), (0x2EAC854, 0x2EDE2C0),
                       (0x2EAC8D6, 0x2EDE2C0), (0x2EBA7E1, 0x2F05CC0),
                       (0x2EBA826, 0x2F05CC0)]:
        ins = read(elf, ".text", site, 5)
        require(ins[0] == 0xE8 and resolve(ins, 1, site) == dest and dest in fdes, "row edge")
    records, bindings, bodies = [], {}, b""
    for name, (index, wrapper, serializer, start) in TYPES.items():
        require(arms[index]["wrapper"] == wrapper and arms[index]["drop"] == start, "arm")
        code = read(elf, ".text", wrapper, fdes[wrapper]["end"] - wrapper)
        edges = [a for a, _, op, arg in Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(code, wrapper)
                 if op == "call" and arg == hex(serializer)]
        require(len(edges) == 1 and serializer in fdes, "inner serializer")
        obj = objects[name]
        raw = read(elf, ".text", start, fdes[start]["end"] - start)
        row = compare(name, obj, raw, bindings)
        row.update(source_offset=len(bodies), fde=fdes[start]["fde"],
                   serializer=serializer, serializer_call=edges[0])
        records.append(row)
        bodies += bytes.fromhex(obj["body"])
        for pos in [0] + [e["offset"] for e in obj["entries"]]:
            bad = bytearray(raw)
            bad[pos] ^= 1
            try:
                compare(name, obj, bad, {})
            except ValueError as exc:
                require(str(exc) == ("redirected call" if pos else "instruction change"),
                        "unexpected rejection")
            else:
                raise ValueError("missed corruption")
        print(name, hex(start), len(raw), "bytes,", len(row["raw_diff_offsets"]),
              "raw differences,", len(row["relocations"]), "relocations, 0 other differences")
    print("GOT, tree tail, normal and unwind edges and 22 corruption controls OK")
    return dict(work_item=HERE.name, component="info-api", target=NODE, sha256=SHA,
                build=BUILD, objects=objects, bindings=bindings, dispatch=arms, records=records), bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    print(HERE.name, NODE, SHA)
    if args.rebuild:
        print(" ".join(BUILD))
        require(build() == saved["objects"] == build(), "object drift")
        variant = build(variant=True)
        sizes = {n: len(bytes.fromhex(variant[n]["body"])) for n in TYPES}
        require(sizes == {"Settlement": 260, "Question": 78, "SpotMeta": 275, "AuctionReply": 70}, "variant drift")
        raw = bytes.fromhex(saved["objects"]["SpotMeta"]["body"])
        wide = bytes.fromhex(variant["SpotMeta"]["body"])
        require([i for i in range(len(raw)) if raw[i] != wide[i]] == [147, 231],
                "token stride variant")
        print("Two builds agree. Rejected u32 tag, Vec, wider state and token variants", sizes)
        print("Wider token preserves extent but changes stride operands at +147 and +231")
    records, bodies = verify(saved["objects"])
    require(saved == records and bodies == (HERE / "bodies.bin").read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
