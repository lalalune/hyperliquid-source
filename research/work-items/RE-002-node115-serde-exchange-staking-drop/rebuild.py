"""Reproduce a complete CStaking destructor and follow its direct relocations."""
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
START = 0x302A740
SYMBOL = "core::ptr::drop_in_place::<fam_a_decode::CStaking>"
GOT = {"_rjem_je_sdallocx": (0x64DF4A0, 0x635DE30),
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
            if kind == 2 and name and size and not offset and size == len(obj.section(section)):
                by_name[name].append((obj, s))
    key, = [k for k in by_name if "8CStaking" in k and "drop_in_place" in k and pretty(k) == SYMBOL]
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

    target = body(START)
    require(len(target) == 1902, "extent")
    callers = []
    for parent, first, second, callee in ((0x2FE66B0, 0x2FE7590, 0x2FEA212, START),
                                           (0x185F330, 0x1860210, 0x1862E92, 0x18A2700)):
        require(len(body(parent)) == 15510, "Exchange visitor")
        for pc in (first, second):
            call = read(pc, 5)
            require(parent <= pc <= frames[parent]["end"] - 5 and call[0] == 232
                    and pc + 5 + int.from_bytes(call[1:], "little", signed=True) == callee,
                    "Exchange caller")
            callers.append(dict(parent=hex(parent), pc=hex(pc), call=call.hex(),
                                destination=hex(callee), extent=len(body(callee))))

    controls = {}
    for profile in ("cold", "default"):
        _, (obj, sym) = symbols(parser, builds / profile)
        code = obj.symbol_bytes(sym)
        require(len(code) != len(target), "control profile extent")
        controls[profile] = dict(length=len(code), sha256=digest(code))

    catalog, (obj, sym) = symbols(parser, builds / "walks")
    code = obj.symbol_bytes(sym)
    refs = fields(parser, obj, sym)
    rels = [r for r, _ in refs]
    check = compare(code, target, rels)
    require(check["relocation_qualified"] and len(rels) == 47, check)
    matches = candidates(code, rels)
    cfi = life["program_frames"](image, frames[START], obj, sym)
    cie, native_cie = (bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie"))
    require(cie == native_cie[:19] + bytes(4) + native_cie[23:], "CIE personality")
    table = obj.section(obj.by_name[".gcc_except_table." + sym[0]])
    require(table == read(frames[START]["lsda"], len(table)), "LSDA")
    cfi["lsda_bytes"] = table.hex()

    def import_site():
        pc = 0x63F0A50
        raw = read(pc, 6)
        slot = pc + 6 + struct.unpack("<i", raw[2:])[0]
        require(raw[:2] == b"\xff\x25" and imports[slot] == "_Unwind_Resume", "unwind import")
        return pc

    children = {}
    placed = bytearray(code)
    for index, (r, name) in enumerate(refs):
        i, k = r["offset"], r["kind"]
        require((k == 4 and code[i-1] in (232, 233) or
                 k == 9 and code[i-2:i] in (b"\xff\x15", b"\xff\x25")) and r["addend"] == -4, "operand")
        label = pretty(name)
        if label not in children:
            child = dict(offsets=[])
            if k == 9:
                dst, referent = GOT[label]
                require(got[dst] == referent, "independent GOT")
                child.update(method="prior GOT", pointee=hex(referent), predicted=hex(dst))
            elif label == "_Unwind_Resume":
                child.update(method="named PLT import", predicted=hex(import_site()))
            else:
                pairs = catalog[name]
                if len(pairs) == 1:
                    owner, token = pairs[0]
                    raw = owner.symbol_bytes(token)
                    mask = [f for f, _ in fields(parser, owner, token)]
                    hits = candidates(raw, mask)
                    child.update(length=len(raw), body_sha256=digest(raw),
                                 candidates=[hex(a) for a in hits], relocation_count=len(mask))
                    if len(hits) == 1:
                        child.update(method="unique complete child", predicted=hex(hits[0]))
                    else:
                        child["method"] = "ambiguous or absent child"
                else:
                    child["method"] = "missing or duplicate symbol"
            children[label] = child
        child = children[label]
        child["offsets"].append(i)
        dst = START + i + 4 + struct.unpack_from("<i", target, i)[0]
        require(child.setdefault("observed", hex(dst)) == hex(dst), "symbol consistency")
        if "predicted" in child:
            require(child["predicted"] == child["observed"], "failed prediction")
        if k == 4 and label != "_Unwind_Resume":
            native = body(dst)
            child.update(native_length=len(native), native_sha256=digest(native))
            if "candidates" in child and len(native) == child["length"]:
                child["candidate_hit"] = hex(dst) in child["candidates"]
        struct.pack_into("<i", placed, i, dst + r["addend"] - START - i)
        require(not compare(code, target, rels[:index] + rels[index+1:])["relocation_qualified"], "omitted field")
    require(placed == target, "destination-conditioned equality")
    protected = {x for r in rels for x in range(r["offset"], r["offset"]+4)}
    for i in set(range(len(code))) - protected:
        bad = bytearray(code)
        bad[i] ^= 1
        require(not compare(bad, target, rels)["relocation_qualified"], "flipped bit")
    # Learn helper families on the first target. Enumerate each other pool using
    # only the sibling's start, without selecting by equality of its call fields.
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from functools import lru_cache
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    radius = 0x40000

    @lru_cache(maxsize=None)
    def signature(address):
        raw = bytearray(body(address))
        out = {}
        consumed = 0
        for ins in md.disasm(bytes(raw), address):
            consumed += ins.size
            offset = ins.address - address
            if ins.mnemonic in ("call", "jmp") and ins.imm_size == 4 and ins.size == 5:
                dst = ins.operands[0].imm
                if address <= dst < frames[address]["end"]:
                    continue
                i = offset + ins.imm_offset
            elif ins.disp_size == 4 and "[rip" in ins.op_str:
                dst = ins.address + ins.size + ins.disp
                i = offset + ins.disp_offset
            else:
                continue
            out[i] = dst
            raw[i:i+4] = bytes(4)
        require(consumed == len(raw), "partial disassembly")
        return bytes(raw), out

    def peer(old, new):
        if old == new:
            return True
        template, x = signature(old)
        fresh, y = signature(new)
        if template != fresh or x.keys() != y.keys():
            return False
        for i, src in x.items():
            dst = y[i]
            if src != dst and (src not in frames or dst not in frames or signature(src) != signature(dst)):
                return False
        return True

    def place(pc):
        result = bytearray(code)
        choices = {}
        for info in children.values():
            old = int(info["observed"], 16)
            if abs(old - START) < radius:
                options = sorted(a for a in sizes[len(body(old))] if a != pc
                                 and abs(a - pc) < radius and peer(old, a))
                require(options and (pc != START or options[0] == old), "reference rank")
                choices[hex(old)] = [hex(a) for a in options]
                pick = options[0]
            else:
                pick = old
            for i in info["offsets"]:
                struct.pack_into("<i", result, i, pick - pc - i - 4)
        return bytes(result), choices

    copies = []
    require(matches == [START, 0x3D0DF30, 0x3F3D430], "whole-FDE siblings")
    owners = (0x3007980, 0x3CF1010, 0x3F22170)
    for pc, owner in zip(matches, owners):
        prediction, options = place(pc)
        dest = body(pc)
        require(dest == prediction, "copy placement")
        unwind = life["program_frames"](image, frames[pc], obj, sym)
        require(read(frames[pc]["lsda"], len(table)) == table, "copy LSDA")
        require(unwind["target_cie"] == cfi["target_cie"], "copy CIE")
        require(len(body(owner)) == 3627, "state owner")
        incoming = []
        for i in (370, 3349):
            call = read(owner+i, 5)
            require(call[0] == 232 and owner+i+5+struct.unpack_from("<i", call, 1)[0] == pc,
                    "state owner transfer")
            incoming.append(dict(caller=hex(owner), offset=i, call=call.hex()))
        alternatives = 0
        for src, values in options.items():
            info, = (v for v in children.values() if v["observed"] == src)
            for alternative in values[1:]:
                control = bytearray(prediction)
                for i in info["offsets"]:
                    struct.pack_into("<i", control, i, int(alternative, 16) - pc - i - 4)
                require(control != dest, "address ambiguity control")
                alternatives += 1
        copies.append(dict(start=pc, end=frames[pc]["end"], target_body_sha256=digest(dest),
                           role="calibration" if pc == START else "copy with lowest-address peer rule",
                           state_owners=incoming, peer_choices=options, rejected_alternatives=alternatives,
                           placement_sha256=digest(prediction), comparison=compare(code, dest, rels),
                           unwind=unwind))
    predicted = sum(len(row["offsets"]) for row in children.values() if "predicted" in row)
    record = dict(target=TARGET, start=START, end=frames[START]["end"], source=SYMBOL,
                  body_sha256=digest(code), target_body_sha256=digest(target), callers=callers,
                  comparison=check, relocations=rels, copies=copies, unwind=cfi, children=children,
                  same_length_fdes=len(sizes[len(code)]), hits=[hex(a) for a in matches],
                  predicted_fields=predicted, conditioned_fields=len(rels)-predicted,
                  placed_sha256=digest(placed), rejected_bit_flips=len(code)-len(protected),
                  rejected_field_omissions=len(rels), controls=controls)
    return code, record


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
    print("body", row["body_sha256"], "target", row["target_body_sha256"])
    for key in ("hits", "controls", "predicted_fields", "conditioned_fields", "rejected_bit_flips",
                "rejected_field_omissions"):
        print(key, row[key])
    print("equal before placement", row["comparison"]["raw_equal_bytes"], "/", len(code))
    for item in row["copies"]:
        print(hex(item["start"]), item["role"], "raw", item["comparison"]["raw_equal_bytes"],
              "placed", len(code), "rejected alternatives", item["rejected_alternatives"])


if __name__ == "__main__":
    main()
