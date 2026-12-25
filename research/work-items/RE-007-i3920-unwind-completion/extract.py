"""Read post-codegen objects for the selected registry windows. Never execute an ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw
from byte_progress import require


def sha(data):
    return hashlib.sha256(data).hexdigest()


# Four source records retain their *linked* displacements. For lookup only,
# restore the addend-free ET_REL field. verify.py requires the emitted relocation
# offsets, types and addends to match this list and binds both byte strings.
LINKED = {
    0x2c4eed0: [[37, 9, -4]],
    0x55bb950: [[37, 9, -4]],
    0x55bba20: [[37, 9, -4]],
    0x37c1a00: [[159, 9, -4], [178, 9, -4], [276, 4, -4]],
}


def source_body(start, source):
    path, off, size, digest = source
    data = (ROOT/path).read_bytes()[off:off+size]
    require(len(data) == size and sha(data) == digest, f"{start:#x} source body")
    for i, _, _ in LINKED.get(start, ()):
        data = data[:i] + bytes(4) + data[i+4:]
    return data


def lookup(start, source):
    return sha(source_body(start, source)) if start in LINKED else source[3]


def targets():
    rows = {}
    for line in (HERE / "sources.tsv").read_text().splitlines()[1:]:
        start, path, offset, length, digest = line.split("\t")
        require(int(start, 16) not in rows, "duplicate source")
        rows[int(start, 16)] = (path, int(offset), int(length), digest)
    return rows


def emitted(obj, sh, at, size, aliases):
    frame = obj.frame(sh, at)
    require(frame is not None and frame["range"] == size, "STT_FUNC and object FDE disagree")
    eh, off, stop, (common, cie), cp = obj._sites[sh, at]
    section = obj.section(eh)
    relocations = obj.relocations(eh)
    fde = section[off:stop]
    require(obj.place(relocations[off+8]) == (sh, at), "initial location binding")
    pc = relocations[off+8]
    require(pc[0] == 2 and fde[8:12] == bytes(4), "PC32 initial location")
    cr = {i-cp: r for i, r in relocations.items() if cp <= i < cp+len(common)}
    fr = {i-off: r for i, r in relocations.items() if off <= i < stop}
    personality = table = None
    if cie["augmentation"] == "zPLR":
        require(set(cr) == {19} and set(fr) == {8, 17}, "unwind relocation fields")
        slot, shift = obj.place(cr[19])
        require(shift == 0 and obj.section(slot) == bytes(8), "DW.ref slot")
        require(set(obj.relocations(slot)) == {0}, "DW.ref pointer")
        kind, sym, addend = obj.relocations(slot)[0]
        personality = [obj.symbol(cr[19][1]), kind, obj.symbol(sym), addend]
        require(kind == 1 and addend == 0 and personality[2] == "rust_eh_personality",
                "DW.ref absolute relocation")
        target, delta = obj.place(fr[17])
        require(delta == 0 and not obj.relocations(target), "LSDA pointer or type relocations")
        require(obj.section_name(target).startswith(".gcc_except_table"), "LSDA section")
        blob = obj.section(target)
        used = len(frame["lsda"])
        require(blob[:used] == frame["lsda"] and len(blob)-used < 4 and not any(blob[used:]),
                "unaccounted LSDA bytes")
        table = [target, obj.sh[target][4], blob.hex(), used]
    else:
        require(cie["augmentation"] == "zR" and not cr and set(fr) == {8}, "zR relocation fields")
    rels = [[i-at, kind, add] for i, (kind, _, add) in sorted(obj.relocations(sh).items())
            if at <= i < at+size]
    require(obj.sh[sh][2] & 4 and obj.section_name(sh).startswith(".text"), "function section")
    dispatch = {}
    if size == 913 and any("cancel_assets" in s for s in aliases):
        kind, sym, add = obj.relocations(sh)[at+590]
        symbol = obj.symbol(sym)
        if "cancel_user_orders" in symbol:
            require((kind, add) == (4, -4), "canceller call relocation")
            dispatch["canceller"] = symbol
    return dict(**dispatch, aliases=aliases, section=sh, function_at=at, file_offset=obj.sh[sh][4]+at,
                rels=rels, cie=common.hex(), fde=fde.hex(), cie_at=cp, fde_at=off,
                frame_offset=obj.sh[eh][4], frame_size=len(section), personality=personality,
                lsda=table, frame_rels=[[i,*r] for i,r in sorted(fr.items())],
                cie_rels=[[i,*r] for i,r in sorted(cr.items())])


def extract(folder, names, wanted):
    keys = {(src[2], lookup(start, src)) for start, src in wanted.items()}
    sizes = {n for n, _ in keys}
    for name in names:
        path = folder/name
        require(path.is_dir(), f"missing build {path}")
        seen = set()
        for file in sorted(path.rglob("*.o")):
            with file.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    continue
                stream.seek(0)
                raw = stream.read()
            obj = uw.Object(raw)
            for sym, sh, at, size in obj.functions():
                if size not in sizes:
                    continue
                body = obj.section(sh)[at:at+size]
                key = (size, sha(body))
                if key not in keys:
                    continue
                record = emitted(obj, sh, at, size, sym)
                ident = (sha(raw), sh, at, size)
                if ident in seen:
                    continue
                seen.add(ident)
                yield dict(build=name, object=file.relative_to(path).as_posix(),
                           object_sha256=ident[0], body_sha256=key[1], **record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("recipes", nargs="*")
    args = parser.parse_args()
    recipes = args.recipes or list(json.loads((HERE/"builds.json").read_text()))
    for row in extract(args.folder, recipes, targets()):
        print(json.dumps(row, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
