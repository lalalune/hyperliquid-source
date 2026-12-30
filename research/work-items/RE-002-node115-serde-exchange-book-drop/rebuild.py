"""Compile and place the complete Book destructor at two Exchange-family cleanup sites."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
START = 0x22FB890
SYMBOL = "core::ptr::drop_in_place::<fam_a_decode::book::Book<fam_a_decode::book::SpotMarket>>"
GOT = {"core::panicking::panic_const::panic_const_add_overflow": (0x64DF520, 0x1681DA0),
       "_rjem_je_sdallocx": (0x64DF4A0, 0x635DE30),
       "core::panicking::panic_in_cleanup": (0x64DF4C0, 0x1680CAB)}


def digest(data):
    return sha256(data).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def pretty(s):
    label = subprocess.check_output(["c++filt", "-s", "rust", s], text=True).strip()
    return re.sub(r"\[[0-9a-f]+\]", "", re.sub(r"\.llvm\.\d+$", "", label))


def symbols(parser, folder):
    by_name = defaultdict(list)
    for file in sorted(folder.glob("*.rcgu.o")):
        data = file.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        obj = parser["Object"](data)
        for s in obj.syms:
            name, kind, section, offset, size = s
            if kind in (1, 2) and name and size and not offset and size == len(obj.section(section)):
                by_name[name].append((obj, s))
    key, = [k for k in by_name if "10SpotMarket" in k and "drop_in_place" in k and pretty(k) == SYMBOL]
    pair, = by_name[key]
    return by_name, pair


def fields(parser, obj, symbol):
    code = obj.symbol_bytes(symbol)
    rows = []
    for i, kind, add, ref in sorted(obj.rels(symbol[2])):
        require(code[i:i+4] == bytes(4) and kind in (2, 4, 9), (i, kind))
        rows.append((dict(offset=i, addend=add, kind=kind, width=4), parser["name"](obj, ref)))
    return rows


def run(root, builds):
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from fde_extents import fde_extents

    parser = runpy.run_path(str(root / "research/work-items/RE-001-node115-lock-name/rebuild.py"))
    image = (root / NODE).read_bytes()
    require(digest(image) == TARGET, "node #115")
    life, prev = parser["LIFE"], parser["PREV"]
    got, imports = prev["relative_relocations"](image), life["dynamic_symbols"](image)
    read = lambda a, n: parser["read_va"](image, a, n)
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    sizes = defaultdict(list)
    for a, frame in frames.items():
        sizes[frame["end"] - a].append(a)

    def body(a):
        return read(a, frames[a]["end"] - a)

    def candidates(raw, rels):
        return sorted(v for v in sizes[len(raw)] if compare(raw, body(v), rels)["relocation_qualified"])

    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    import advice

    expected = advice.advice(builds / "baseline") + "\n"
    require(expected == (builds / "advice.txt").read_text(encoding="utf-8"), "inline policy")
    _, (control, csym) = symbols(parser, builds / "baseline")
    old = control.symbol_bytes(csym)
    require(len(old) == 1142, "unmodified inlining control")
    catalog, (obj, sym) = symbols(parser, builds / "retained")
    code = obj.symbol_bytes(sym)
    refs = fields(parser, obj, sym)
    rels = [r for r, _ in refs]
    require(len(code) == 1078 and len(rels) == 35, "whole symbol")
    hits = candidates(code, rels)
    require(hits == [START, 0x2315540], "masked peers")
    protected = {i for r in rels for i in range(r["offset"], r["offset"]+4)}
    table = obj.section(obj.by_name[".gcc_except_table." + sym[0]])
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def field(pc, i):
        return pc + i + 4 + struct.unpack("<i", read(pc + i, 4))[0]

    def edges(pc):
        return [int(ins.op_str, 16) for ins in md.disasm(body(pc), pc)
                if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x")
                and not pc <= int(ins.op_str, 16) < frames[pc]["end"]]

    def nearest(pc, size, wanted):
        options = sorted((a for a in sizes[size] if edges(a) == wanted),
                         key=lambda a: (abs(a-pc), a))
        require(options and (len(options) == 1 or abs(options[0]-pc) < abs(options[1]-pc)),
                "nearest helper")
        return options

    def source_location(i, dest):
        _, _, _, ref = next(row for row in obj.rels(sym[2]) if row[0] == i)
        (owner, item), = catalog[ref[0]]
        source = owner.symbol_bytes(item)
        require(len(source) == 24, "Location extent")
        native = read(dest, 24)
        size, line, column = struct.unpack_from("<QII", native, 8)
        path = read(got[dest], size)
        (pos, kind, add, filename), = owner.rels(item[2])
        require((pos, kind, add) == (0, 1, 0), "filename pointer")
        source_path = owner.symbol_bytes(filename).removesuffix(b"\x00")
        require(source_path.endswith(b"/hashbrown-0.15.2/src/raw/mod.rs")
                and len(source_path) == struct.unpack_from("<Q", source, 8)[0], "compiler path")
        require(path.endswith(b"/hashbrown-0.15.2/src/raw/mod.rs") and source[16:] == native[16:],
                "hashbrown panic line")
        return dict(line=line, column=column, source_suffix="hashbrown-0.15.2/src/raw/mod.rs",
                    native_length=size, target_filename_sha256=digest(path))

    def anchors(pc, outer):
        # Earlier 837-byte reader-family drops select the pair of user-map callees.
        # A second pair of cleanup helpers is found by its direct internal destinations.
        require(len(body(outer)) == 837, "outer")
        pair = field(outer, 22)
        require(len(body(pair)) == 417, "pair")
        level, iteration = field(pair, 102), field(pair, 167)
        tree, queue = field(outer, 498), field(outer, 510)
        unwind = field(outer, 652)
        half = nearest(pc, 208, [level, iteration, unwind])
        users = nearest(pc, 102, [tree, queue, unwind])
        require(read(unwind, 2) == b"\xff\x25" and imports[field(unwind, 2)] == "_Unwind_Resume",
                "PLT name")
        params = {122: level, 303: level, 187: iteration, 368: iteration, 743: tree, 755: queue,
                  815: field(outer, 570), 824: field(outer, 579), 839: field(outer, 594),
                  848: field(outer, 603), 895: unwind, 958: half[0], 1060: users[0], 1068: unwind}
        return params, dict(outer=hex(outer), pair=hex(pair), half=list(map(hex, half)),
                            users=list(map(hex, users)))

    def caller(pc, owner, offsets):
        calls = []
        for i in offsets:
            require(i+5 <= len(body(owner)) and body(owner)[i] == 232 and field(owner, i+1) == pc,
                    "caller transfer")
            calls.append(dict(site=hex(owner+i), bytes=read(owner+i, 5).hex()))
        return dict(owner=hex(owner), length=len(body(owner)), calls=calls)

    # These calls are shared across both instantiations. Choose the closest
    # complete child to the center of the pair, using its own compiler fields.
    shared, common = {}, {}
    for i in (966, 1033, 1045):
        label, = [s for row, s in refs if row["offset"] == i]
        (owner, key), = catalog[label]
        child = owner.symbol_bytes(key)
        mask = [r for r, _ in fields(parser, owner, key)]
        options = sorted(candidates(child, mask), key=lambda a: (abs(2*a-sum(hits)), a))
        require(len(options) >= 2 and abs(2*options[0]-sum(hits)) < abs(2*options[1]-sum(hits)),
                "ambiguous shared helper distance")
        shared[str(i)] = list(map(hex, options))
        common[i] = options[0]
    require(len(body(common[1033])) == 147, "CloidTracker")
    vector = field(common[1033], 129)
    require(len(body(vector)) == 195, "vector drop")
    common.update({558: vector, 985: vector})

    results = []
    for pc, outer, owner in ((START, 0x187C3D0, 0x187B310), (0x2315540, 0x18AAB80, 0x187EE50)):
        witnesses = [caller(pc, owner, (48, 144))]
        if pc == START:
            witnesses.append(caller(pc, 0x185F330, (0x185F7FA-0x185F330, 0x1862F1C-0x185F330)))
        require(len(body(owner)) == 195, "vector owner")
        params, peers = anchors(pc, outer)
        params.update(common)
        linked = bytearray(code)
        proof = []
        for r, symbol in refs:
            i, k = r["offset"], r["kind"]
            require(r["addend"] == -4, "addend")
            label = pretty(symbol)
            extra = {}
            if k == 9:
                dst, referent = GOT[label]
                require(got[dst] == referent and code[i-2:i] in (b"\xff\x15", b"\xff\x25", b"\x8b\x2d"),
                        "GOT reference")
                extra["referent"] = hex(referent)
            elif k == 2:
                dst = params[i]
                require(code[i-3:i] == b"\x48\x8d\x3d", "panic location load")
                extra["location"] = source_location(i, dst)
                label = "core::panic::Location"
            else:
                dst = params[i]
                require(k == 4 and code[i-1] in (232, 233), "direct call or tail")
                if dst in frames:
                    native = body(dst)
                    extra.update(native_length=len(native), native_sha256=digest(native))
                    pairs = catalog.get(symbol, [])
                    if len(pairs) == 1:
                        other, key = pairs[0]
                        child = other.symbol_bytes(key)
                        extra.update(length=len(child), sha256=digest(child))
                        if len(child) == len(native):
                            mask = [f for f, _ in fields(parser, other, key)]
                            extra["comparison"] = compare(child, native, mask)
            struct.pack_into("<i", linked, i, dst-pc-i-4)
            proof.append(dict(offset=i, name=label, destination=hex(dst), **extra))
        captured = body(pc)
        require(linked == captured, "placement")
        negatives = 0
        options = {**shared, "958": peers["half"], "1060": peers["users"]}
        for key, pool in options.items():
            for other in pool[1:]:
                bad = bytearray(linked)
                i = int(key)
                struct.pack_into("<i", bad, i, int(other, 16)-pc-i-4)
                require(bad != captured, "non-nearest peer")
                negatives += 1
        other_outer = 0x18AAB80 if pc == START else 0x187C3D0
        swapped = bytearray(linked)
        for i, value in anchors(pc, other_outer)[0].items():
            struct.pack_into("<i", swapped, i, value-pc-i-4)
        require(swapped != captured, "wrong family")
        cfi = life["program_frames"](image, frames[pc], obj, sym)
        c, d = [bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie")]
        require(c == d[:19]+bytes(4)+d[23:] and read(frames[pc]["lsda"], len(table)) == table,
                "personality-masked CIE and LSDA")
        for index, item in enumerate(rels):
            require(not compare(code, captured, rels[:index]+rels[index+1:])["relocation_qualified"],
                    "omission")
            bad = bytearray(linked)
            bad[item["offset"]] ^= 1
            require(bad != captured, "misdirected address")
        for i in set(range(len(code))) - protected:
            bad = bytearray(code)
            bad[i] ^= 1
            require(not compare(bad, captured, rels)["relocation_qualified"], "nonfield flip")
        results.append(dict(start=pc, end=frames[pc]["end"], callers=witnesses,
                            target_body_sha256=digest(captured), placement_sha256=digest(linked),
                            comparison=compare(code, captured, rels), anchors=peers, references=proof,
                            unwind=cfi, rejected_non_nearest=negatives, rejected_swapped_outer=True,
                            rejected_bit_flips=len(code)-len(protected),
                            rejected_omissions=len(rels), rejected_redirects=len(rels)))
    return code, dict(target=TARGET, source=SYMBOL, body_sha256=digest(code), relocations=rels,
                      control=dict(length=len(old), sha256=digest(old)), same_length_fdes=len(sizes[len(code)]),
                      lsda=table.hex(), shared_candidates=shared, copies=results)


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("builds", type=Path)
    arg.add_argument("--root", type=Path, default=HERE.parents[2])
    arg.add_argument("--write", action="store_true")
    args = arg.parse_args()
    code, row = run(args.root.resolve(), args.builds.resolve())
    for name, data in (("bodies.bin", code), ("records.json", (json.dumps(row, indent=2)+"\n").encode())):
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print("node", TARGET)
    print("body", row["body_sha256"], "control", row["control"])
    print("same-length FDEs", row["same_length_fdes"], "LSDA bytes", len(row["lsda"])//2)
    for item in row["copies"]:
        print(hex(item["start"]), "raw", item["comparison"]["raw_equal_bytes"],
              "nonfields", item["comparison"]["equal_non_relocation_bytes"],
              "placed", len(code), "target", item["target_body_sha256"])


if __name__ == "__main__":
    main()
