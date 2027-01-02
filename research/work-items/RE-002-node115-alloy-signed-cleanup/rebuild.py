"""RE-002 #11389. Resolve two Alloy drop sections while withholding both FDEs."""
import argparse
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack, pack, unpack_from
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DROPS = {"TxEip7702": (0x1718220, 279), "TxEip4844": (0x176bce0, 113)}
# Disjoint bodies identified by alloc-vector-link and sysroot-call-link.
HELPERS = {
    "_rjem_je_sdallocx": (0x635de30, "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"),
    "panic_fmt": (0x1680e80, "28fc3434a04bb9e49d5a0164306a5c31abf6bce26425d99d27031ac1c9beb2e3"),
    "panic_in_cleanup": (0x1680cab, "7604c0d4f26a7d70e59c5dcb8a39928bfd7207a5d4439d91d8fb1e50be9846e7"),
}


def digest(raw):
    return sha256(raw).hexdigest()


def require(condition, description):
    if not condition:
        raise ValueError(description)


def destination(data, base, i):
    return base + i + 4 + unpack_from("<i", data, i)[0]


def compiler(build):
    path, = sorted((build / "release/deps").glob("signed_cleanup-*.o"))
    obj = ELFFile(BytesIO(path.read_bytes()))
    table = obj.get_section_by_name(".symtab")
    sections = {}
    for symbol in table.iter_symbols():
        if symbol["st_info"]["type"] != "STT_FUNC" or "drop_in_place" not in symbol.name:
            continue
        names = [t for t in DROPS if t in symbol.name]
        if not names:
            continue
        tx, = names
        key = tx if "6Signed" in symbol.name else "inner"
        section = obj.get_section(symbol["st_shndx"])
        require(key not in sections and symbol["st_value"] == 0 and
                symbol["st_size"] == section.data_size and section["sh_flags"] & 4, "function")
        sections[key] = section, symbol.name
    require(set(sections) == set(DROPS) | {"inner"}, "three compiler bodies")
    items = {}
    ro = set()
    sites = set()
    for key, (sec, name) in sections.items():
        refs = []
        for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
            offset, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
            require(add == -4 and sec.data()[offset:offset+4] == bytes(4), "compiler operand")
            sym = table.get_symbol(r["r_info_sym"])
            if kind == 9:
                label, = [k for k in HELPERS if sym.name.endswith(k)]
            elif kind == 4 and sym.name == "_Unwind_Resume":
                label = sym.name
            else:
                target = obj.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0, "symbol offset")
                if kind == 4 and target.name == sections["inner"][0].name:
                    label = "inner"
                elif kind == 2 and target.name.startswith(".rodata."):
                    label = "literal"
                    ro.add(target.data())
                else:
                    require(kind == 2 and target.name.startswith(".data.rel.ro.") and
                            target.data_size == 24, "Rust location")
                    label = "location"
                    ptr, = obj.get_section_by_name(".rela" + target.name).iter_relocations()
                    require(ptr["r_offset"] == 0 and ptr["r_info_type"] == 1, "file path")
                    file = table.get_symbol(ptr["r_info_sym"])
                    start = file["st_value"] + ptr["r_addend"]
                    size, = unpack_from("<Q", target.data(), 8)
                    raw = obj.get_section(file["st_shndx"]).data()[start:start+size]
                    require(len(raw) == size and raw.endswith(b"/once/futex.rs"), "Once path")
                    sites.add((raw, target.data()[8:]))
            refs.append(dict(offset=offset, kind=kind, addend=add, role=label))
        items[key] = (name, sec.data(), refs)
    message, = ro
    location, = sites
    require(message.endswith(b"invalid Once state"), "Once literal")
    return items, message, location


def place(raw, refs, addr, plan, displaced=None):
    out = bytearray(raw)
    for r in refs:
        i = r["offset"]
        value = plan[r["role"]] + (8 if i == displaced else 0)
        out[i:i+4] = pack("<i", value + r["addend"] - addr - i)
    return bytes(out)


def resolve(elf, frames, items, message, location, fill):
    text = elf.get_section_by_name(".text")
    base, code = text["sh_addr"], bytearray(text.data())
    for a, n in DROPS.values():
        require(frames[a] == a+n, "FDE extent")
        code[a-base:a-base+n] = bytes([fill])*n
    got = elf.get_section_by_name(".got")
    dyn = {a: b for a, k, b in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if k == 8}
    fixed = {}
    for role, (a, expected) in HELPERS.items():
        require(digest(code[a-base:frames[a]-base]) == expected, role)
        fixed[role], = [ptr for ptr, dst in dyn.items() if dst == a and
                        0 <= ptr-got["sh_addr"] < got.data_size]
    symbols = elf.get_section_by_name(".dynsym")
    slot, = [r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_info_type"] == 7 and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    buf, start = plt.data(), plt["sh_addr"]
    fixed["_Unwind_Resume"], = [start+i for i in range(0, len(buf), 16)
                                if buf[i:i+2] == b"\xff\x25" and destination(buf, start, i+2) == slot]
    # Rebuild the unsigned transaction's entire code at every same-size FDE.
    _, raw, refs = items["inner"]
    children = sorted(a for a, b in frames.items() if b-a == len(raw)
                      and place(raw, refs, a, fixed) == code[a-base:b-base])
    origin = DROPS["TxEip4844"][0]
    ordered = sorted(children, key=lambda a: abs(a-origin))
    require(ordered and (len(ordered) == 1 or abs(ordered[0]-origin) < abs(ordered[1]-origin)),
            "no unique nearest child")
    fixed["inner"] = ordered[0]
    ro = elf.get_section_by_name(".rodata")
    data = elf.get_section_by_name(".data.rel.ro")
    literals, descriptors = ro.data(), data.data()
    path, tail = location
    locations = set()
    for ptr, dst in dyn.items():
        i, j = dst - ro["sh_addr"], ptr - data["sh_addr"]
        if (0 <= i <= len(literals)-len(path) and literals[i:i+len(path)] == path
                and 0 <= j <= len(descriptors)-24 and descriptors[j+8:j+24] == tail):
            locations.add(ptr)
    starts = sorted(frames)
    peers = []
    pattern = rb"\x48\x8d\x3d....\x48\x8d\x15....\xbe" + re.escape(pack("<I", len(message)*2+1)) + rb"\xff\x15"
    for m in re.finditer(pattern, code, re.S):
        i = m.start()
        pc = base+i
        a = starts[bisect_right(starts, pc)-1]
        if not a <= pc <= frames[a]-25 or any(a == va for va, n in DROPS.values()):
            continue
        string, loc, got_slot = [destination(code, base, i+j) for j in (3, 10, 21)]
        pos = string - ro["sh_addr"]
        if (got_slot == fixed["panic_fmt"] and loc in locations and pos >= 0
                and literals[pos:pos+len(message)] == message):
            peers.append(dict(frame=a, pc=pc, literal=string, location=loc))
    plans = {}
    for key, (a, n) in DROPS.items():
        before = max((p for p in peers if p["pc"] < a), key=lambda p: p["pc"])
        after = min((p for p in peers if p["pc"] >= a+n), key=lambda p: p["pc"])
        pair, = {(p["literal"], p["location"]) for p in (before, after)}
        plan = dict(fixed, literal=pair[0], location=pair[1])
        plans[key] = dict(binds=plan, before=before, after=after)
    return dict(plans=plans, matching_children=children, peer_count=len(peers),
                literal=message.decode(), file=path.decode(), locations=sorted(locations),
                source_coordinates=unpack_from("<II", tail, 8))


def rebuild(root, build):
    sys.path.insert(0, str(root / "tools"))
    from fde_extents import fde_extents
    from byte_progress import compare

    image = (root / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node digest")
    _, extents, _ = fde_extents(image)
    frames = {r["start"]: r["end"] for r in extents if r["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    items, message, location = compiler(build)
    result = resolve(elf, frames, items, message, location, 0)
    require(result == resolve(elf, frames, items, message, location, 255), "withheld fields")
    records = []
    inputs, outputs = bytearray(), bytearray()
    text = elf.get_section_by_name(".text")
    offset = text["sh_offset"] - text["sh_addr"]
    for key, (a, n) in DROPS.items():
        name, raw, refs = items[key]
        require(len(raw) == n, "compiler length")
        plan = result["plans"][key]["binds"]
        out = place(raw, refs, a, plan)
        target = image[offset+a:offset+a+n]
        fields = [dict(r, width=4) for r in refs]
        comparison = compare(raw, target, fields)
        require(comparison["relocation_qualified"] and out == target, key)
        mask = {i for r in refs for i in range(r["offset"], r["offset"]+4)}
        hits = [addr for addr, end in frames.items() if end-addr == n
                and all(byte == image[offset+addr+i] for i, byte in enumerate(raw) if i not in mask)]
        require(hits == [a], "ambiguous compiler match")
        for i in range(n):
            neg = bytearray(raw)
            neg[i] ^= 1
            if i not in mask:
                require(place(neg, refs, a, plan) != target, "changed compiler literal")
        for r in refs:
            require(place(raw, refs, a, plan, r["offset"]) != target, "displaced reference")
        if key == "TxEip4844":
            for child in result["matching_children"]:
                if child != plan["inner"]:
                    require(place(raw, refs, a, dict(plan, inner=child)) != target, "alternate child")
        other, = [v for k, v in result["plans"].items() if k != key]
        for role in ("literal", "location"):
            alt = dict(plan)
            alt[role] = other["binds"][role]
            require(place(raw, refs, a, alt) != target, "alternate data cluster")
        records.append(dict(start=a, end=a+n, symbol=name, source_offset=len(outputs),
                            source_body_sha256=digest(out), target_body_sha256=digest(target),
                            compiler_sha256=digest(raw), compiler_fields=fields, unlinked=comparison,
                            literal_flips_rejected=n-len(mask), matching_fdes=hits, shifted_fields_rejected=len(refs),
                            other_cluster_rejected=2))
        print(hex(a), key, comparison["raw_equal_bytes"], "->", n, "/", n, "fields", len(refs))
        inputs.extend(raw)
        outputs.extend(out)
    doc = dict(target_sha256=TARGET, lock_sha256=digest((HERE / "Cargo.lock").read_bytes()),
               probe_sha256=digest((HERE / "probe.rs").read_bytes()),
               helper_sha256=HELPERS, placement=result, records=records)
    return {"input.bin": inputs, "linked.bin": outputs,
            "records.json": (json.dumps(doc, indent=2) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--root", type=Path, default=HERE.parents[2])
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, payload in rebuild(args.root.resolve(), args.build).items():
        if args.write:
            (HERE / name).write_bytes(payload)
        require((HERE / name).read_bytes() == payload, name)
        print(digest(payload), name)
