"""RE-012 #3921. Compare #115 meta and the projection cleanup graph offline."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / "RE-012-info-annotation-collector-115/compare.py"))
q, timing = base["q"], base["timing"]
sha, require = q["sha"], q["require"]
WINDOW_PREFIX = "node115-info-meta-by-name-"
HANDLER, PROJECT = 0x297B760, 0x2F18A60
DROPM, DROPU = 0x2F19720, 0x2F19790
DEQUE, TREE, STEP = 0x2EE1BB0, 0x2F0D370, 0x2F0A4D0
FREE, RESUME = base["FREE"], base["RESUME"]
UNWRAP = ("13unwrap_failed", 9, 0x64DF830)
SLOTS = {0x64DF4A0: 0x635DE30, 0x64E6A68: 0x446AF70, 0x64E5090: PROJECT,
         0x64E4EC8: 0x3C07600, 0x64DF4C0: 0x1680CAB, 0x64DF830: 0x1680C10}
LOC = {0x64616F0: (600, 48), 0x6461720: (198, 39)}
ROOTS = {HANDLER: "Meta request by DEX name", PROJECT: "Project markets and margin tables for meta"}
STEP_CALL = ("10dying_next17", 4, STEP)
PLAN = {
    HANDLER: (341, "7handler17", [FREE, ("7resolve17", 9, 0x64E6A68),
                                 ("7project17", 9, 0x64E5090), FREE, FREE, RESUME]),
    PROJECT: (416, "7project17", [("8universe17", 4, 0x2EE5820), ("7margins17", 4, 0x2EED5F0),
                               ("classify", 9, 0x64E4EC8), ("ptr325drop", 4, DROPM),
                               ("panic_in_cleanup", 9, 0x64DF4C0), ("Vec$LT$peer..Item", 4, DROPU), RESUME]),
    DROPM: (102, "ptr325drop", [("_ZN99_", 4, TREE), ("_ZN94_", 4, DEQUE), FREE, FREE, RESUME]),
    DROPU: (120, "Vec$LT$peer..Item", [FREE, FREE]),
    DEQUE: (263, "_ZN94_", [FREE, FREE]),
    TREE: (239, "_ZN99_", [STEP_CALL, FREE, STEP_CALL]),
    STEP: (958, "10dying_next17", [FREE] * 4 + [
        ("anon.", 2, 0x64616F0), UNWRAP, ("anon.", 2, 0x6461720), UNWRAP]),
}
PARTIAL = {0x446AF70: "7resolve17", 0x2EE5820: "8universe17", 0x2EED5F0: "7margins17"}


MARGINS, UNIVERSE, DEDUP = 0x2EED5F0, 0x2EE5820, 0x2EEA240
ROOTS[MARGINS] = "Build the meta margin table map"
SLOTS.update({0x64E8B68: 0x2EEE970, 0x64DF480: 0x6355830, 0x64DF498: 0x141E264,
              0x64DF590: 0x63577F0, 0x64DF588: 0x635A7A0, 0x64E6DC8: 0x2F138F0})
ALLOC, ERROR = base["ALLOC"], base["ERROR"]
MORE = {
    MARGINS: ("tables", 343, "margins", [
        ("7collect17", 4, 0x2EEC2D0), ("5dedup17", 4, DEDUP), ("4tree17", 4, 0x2F08780),
        ("9shrink_to17", 4, 0x2EE0960), ("5small17", 4, 0x2ED9EE0), ("large", 9, 0x64E8B68),
        ("ptr161drop", 4, 0x2EEE2A0), RESUME, ("panic_in_cleanup", 9, 0x64DF4C0),
        ("ptr137drop", 4, 0x2EEE190), RESUME]),
    UNIVERSE: ("markets", 253, "_ZN98_", [
        ERROR, ALLOC, ("_rjem_mallocx", 9, 0x64DF590), ("4fold17", 4, 0x2EDDFA0),
        ERROR, ("Vec$LT$peer..Item", 4, 0x2EE9350), RESUME]),
    DEDUP: ("tables", 554, "8dedup_by17", [FREE]*3),
    0x2EEE190: ("tables", 144, "ptr137drop", [FREE]*2),
    0x2EEE2A0: ("tables", 86, "ptr161drop", [("_ZN94_", 4, DEQUE), FREE, FREE, RESUME]),
    0x2EE9350: ("markets", 120, "Vec$LT$peer..Item", [FREE]*2),
    0x2EE0960: ("markets", 327, "9shrink_to17", [
        ("memcpy", 9, 0x64DF508), ("memcpy", 9, 0x64DF508), ("memmove", 9, 0x64DF568),
        ("_rjem_realloc", 9, 0x64DF588), ERROR, FREE, ("_ZN125_", 4, 0x2EDE900), RESUME]),
}


def objects(build):
    tags = {va: probe[1] for va, probe in PLAN.items()} | PARTIAL
    found = {}
    for path in sorted((build / "direct").glob("handler.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            for va, tag in tags.items():
                if tag not in sym.name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                require(va not in found and sym["st_value"] == 0 and
                        sym["st_size"] == sec["sh_size"], "unique whole symbol")
                found[va] = elf, sec, sym.name
    require(tags.keys() == found.keys(), "incomplete object set")
    return found


def bindings(node, elf, sec):
    image = ELFFile(io.BytesIO(node.data))
    rel = image.get_section_by_name(".rela.dyn")
    expected = SLOTS | dict.fromkeys(LOC, 0x43A956)
    slots = [(a, k, v) for a, k, v in struct.iter_unpack("<QQq", rel.data()) if a in expected]
    require(sorted(slots) == sorted((a, 8, v) for a, v in expected.items()), "RELATIVE")
    stub = node.read(RESUME[2], 6, ".plt")
    require(stub[:2] == b"\xff\x25" and RESUME[2] + 6 + struct.unpack("<i", stub[2:])[0]
            == 0x64EE178, "resume PLT")
    plt = image.get_section_by_name(".rela.plt")
    symbol, = [k >> 32 for a, k, v in struct.iter_unpack("<QQq", plt.data())
               if a == 0x64EE178 and k & 0xffffffff == 7 and v == 0]
    require(image.get_section(plt["sh_link"]).get_symbol(symbol).name == RESUME[0], "resume import")
    source = node.read(0x43A956, 95, ".rodata")
    require(source == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"
            b"library/alloc/src/collections/btree/navigate.rs", "navigate source")
    refs = [s for _, k, _, _, s in timing["relocations"](elf, sec.name) if k == 2]
    locations = {}
    for ref, (addr, pos) in zip(refs, LOC.items(), strict=True):
        data = elf.get_section(ref["st_shndx"])
        (off, kind, _, addend, path), = timing["relocations"](elf, data.name)
        require((off, kind, addend, ref["st_value"]) == (0, 1, 0, 0), "Location relocation")
        require(elf.get_section(path["st_shndx"]).data()[path["st_value"]:][:95] == source,
                "object Location path")
        raw = node.read(addr, 24, ".data.rel.ro")
        require(data.data() == raw == struct.pack("<QQII", 0, 95, *pos), "Location")
        locations[hex(addr)] = raw.hex()
    imports = {}
    for va, name in [(0x64DF508, "memcpy"), (0x64DF568, "memmove")]:
        idx, = [k >> 32 for a, k, v in struct.iter_unpack("<QQq", rel.data())
                if a == va and k & 0xffffffff == 6 and v == 0]
        require(image.get_section(rel["sh_link"]).get_symbol(idx).name == name, "libc import")
        imports[hex(va)] = name
    return dict(imports=imports, slots=sorted(slots), stub=stub.hex(), import_name=RESUME[0],
                locations=locations, source=source.decode())


def controls(node):
    calls = {}
    for start, target, expected in [
        (0x2978CD0, 0x29B5660, [0x2978D40]),
        (0x29B5660, 0x2A54310, [0x29B56EB, 0x29B5E8C]),
        (0x2A54310, HANDLER, [0x2A544B4, 0x2A548AC]),
    ]:
        sites = {i.address: i.bytes.hex() for i in node.instructions(start)
                 if i.mnemonic == "call" and i.op_str == hex(target)}
        require(list(sites) == expected, "meta poll path")
        calls[hex(start)] = sites
    checks = {}
    for va, offset, sequence in [
        (HANDLER, 0x1b, ["cmp r12, 0x65", "jb 0x297b7a0"]),
        (HANDLER, 0x34, ["mov qword ptr [r15 + 0x18], r12", "mov word ptr [r15], 0x158"]),
        (HANDLER, 0x5d, ["cmp eax, 0x1a2", "jne 0x297b81c"]),
        (PROJECT, 0x57, ["neg rcx", "jno 0x2f18ae0"]),
        (0x2EEC2D0, 0x6a, ["mov ebx, dword ptr [rax]"]),
        (0x2EEC2D0, 0x4b7, ["mov ebp, dword ptr [rax]"]),
        (DEDUP, 0x40, ["mov ecx, dword ptr [r12 - 0x38]", "cmp ecx, dword ptr [r12 - 0x70]"]),
        (0x2EED5F0, 0x7a, ["cmp rdx, 0x40", "jbe 0x2eed6af"]),
    ]:
        ins = [i for i in node.instructions(va) if i.address >= va+offset][:len(sequence)]
        require(ins[0].address == va+offset and
                [i.mnemonic+" "+i.op_str for i in ins] == sequence, "boundary instruction")
        checks[hex(va+offset)] = sequence
    require([n < 101 for n in (0, 100, 101, 102, 2**63-1)] == [True, True, False, False, False],
            "byte length")
    require([n <= 64 for n in (0, 1, 63, 64, 65)] == [True, True, True, True, False],
            "postprocessing size")
    # Compare decoded head correction and split against circular indexing.
    count = 0
    for cap in range(17):
        for head in range(cap+1):
            for length in range(cap+1):
                begin = head - (cap if head >= cap else 0) if length else 0
                end = min(begin + length, cap)
                extra = max(0, length - (cap - begin))
                require(list(range(begin, end)) + list(range(extra)) ==
                        [(head+i) % cap for i in range(length)], "deque split")
                count += 1
    for va, at, slot in [(0x2EEC2D0, 0x2EEC36D, 0x64E6DC8), (0x2EEC2D0, 0x2EEC7B8, 0x64E6DC8)]:
        ins, = [i for i in node.instructions(va) if i.address == at]
        require(ins.bytes[:2] == bytes.fromhex("ff15") and
                at+6+struct.unpack("<i", ins.bytes[2:])[0] == slot, "tier conversion call")
        calls[hex(at)] = ins.bytes.hex()
    return dict(calls=calls, checks=checks, deque_cases=count)


def additional(node, build, rows, helpers, blob):
    definitions = {}
    for mode in ("tables", "markets"):
        for path in sorted((build / mode).glob("handler.peer*.o")):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                if sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]:
                    definitions.setdefault((mode, sym.name), []).append((elf, sec))
    # Follow the two local drop definitions from the exact selected callers.
    selected = {}
    for va, (mode, size, tag, plan) in MORE.items():
        if va in selected:
            elf, sec, name = selected[va]
        else:
            (elf, sec, name), = [(elf, sec, name) for (kind, name), pairs in definitions.items()
                                if mode == kind and (name == tag if tag == "margins" else tag in name)
                                for elf, sec in pairs]
        row = base["compare"](node, elf, sec, va, (size, tag, plan))
        row.update(build=mode, symbol=name, instructions=len(node.instructions(va)))
        for field in row["fields"]:
            addr = int(field["dest"], 16)
            dest = SLOTS.get(addr, addr)
            if dest not in (RESUME[2], 0x64DF508, 0x64DF568):
                field["target_fde"] = node.frame(dest)
            if dest in (0x2EEE190, 0x2EEE2A0, 0x2EE9350):
                symbol = field["symbol"].removeprefix(".text.")
                matches = [(e, s, symbol) for e, s in definitions[mode, symbol]
                           if not field["symbol"].startswith(".text.") or e is elf]
                selected[dest], = matches
        if va in ROOTS:
            row.update(offset=len(blob), label=ROOTS[va])
            rows.append(row)
            blob.extend(sec.data())
        else:
            helpers.append(row)
    alternatives = {}
    for mode, name, va in [("markets", "margins", MARGINS), ("tables", "_ZN98_", UNIVERSE),
                           ("markets", "4fold17", 0x2EDDFA0), ("tables", "5small17", 0x2ED9EE0),
                           ("tables", "7collect17", 0x2EEC2D0), ("tables", "9shrink_to17", 0x2EE0960),
                           ("tables", "7project17", PROJECT), ("markets", "7project17", PROJECT)]:
        sec, = [sec for (kind, sym), pairs in definitions.items()
                if kind == mode and (sym == name if name == "margins" else name in sym)
                for _, sec in pairs]
        target = node.code(va)
        require(len(sec.data()) != len(target), "alternative changed")
        alternatives[mode + ":" + hex(va)] = dict(raw=sec.data().hex(), target_sha256=sha(target),
                                                   size=len(sec.data()), target_size=len(target))
    return alternatives


def width_control(node, build):
    source = (HERE / "peer.rs").read_bytes()
    wide = (build / "wide/peer.rs").read_bytes()
    require(wide != source and wide == source.replace(b"u32, Value", b"u64, Value"),
            "only widen output keys")
    choices = []
    for path in (build / "wide").glob("handler.peer*.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sec in obj.iter_sections():
            if sec.name.startswith(".text.") and "10dying_next17" in sec.name:
                choices.append((obj, sec))
    (elf, sec), = choices
    raw = sec.data()
    require(len(raw) == len(node.code(STEP)), "wide extent")
    fields = []
    for r, (tag, kind, dest) in zip(timing["relocations"](elf, sec.name), PLAN[STEP][2], strict=True):
        offset, k, sym, addend, _ = r
        require(tag in sym and k == kind and addend == -4, "wide reference")
        fields.append(dict(offset=offset, symbol=sym, kind=k, addend=addend, dest=hex(dest)))
    placed = base["place"](STEP, raw, fields)
    diff = [i for i, (x, y) in enumerate(zip(placed, node.code(STEP), strict=True)) if x != y]
    require(diff[0] == 99 and placed[99] == 120 and node.code(STEP)[99] == 72, "wide control")
    print("64-bit output keys rejected:", len(diff), "bytes still differ after placement")
    return dict(source_sha256=sha(wide), raw=raw.hex(), fields=fields, differences=diff)


def census(build):
    node = q["Image"](q["NODE"])
    objs = objects(build)
    rows, helpers, blob = [], [], bytearray()
    for va, plan in PLAN.items():
        elf, sec, symbol = objs[va]
        row = base["compare"](node, elf, sec, va, plan)
        row["symbol"] = symbol
        row["instructions"] = len(node.instructions(va))
        for field in row["fields"]:
            dest = int(field["dest"], 16)
            dest = SLOTS.get(dest, dest)
            if dest in objs:
                _, dsec, name = objs[dest]
                require(field["symbol"] in (name, dsec.name), "internal definition")
            if dest not in LOC and dest != RESUME[2]:
                field["target_fde"] = node.frame(dest)
        if va in ROOTS:
            row.update(offset=len(blob), label=ROOTS[va])
            blob.extend(sec.data())
            rows.append(row)
        else:
            helpers.append(row)
    alternatives = additional(node, build, rows, helpers, blob)
    for row in rows:
        row["start"], row["end"] = int(row["start"], 16), int(row["end"], 16)
        row["source_offset"] = row.pop("offset")
        row["source_body_sha256"] = row.pop("raw_sha256")
        row["relocations"] = row.pop("fields")
        row.setdefault("build", "direct")
    partial = {}
    for va in PARTIAL:
        elf, sec, symbol = objs[va]
        actual = node.code(va)
        require(len(sec.data()) != len(actual), "partial extent changed")
        partial[hex(va)] = dict(symbol=symbol, raw=sec.data().hex(), frame=node.frame(va),
                                target=actual.hex(), source_size=len(sec.data()), target_size=len(actual))
    model = ROOT / "src/info-api/identity/model/src"
    deps = HERE.parent / "RE-012-info-query-cleanup-115"
    files = [model / "lib.rs", model / "error.rs", deps / "Cargo.toml", deps / "Cargo.lock",
             HERE / "handler.rs", HERE / "peer.rs", HERE / "collectors.rs"]
    doc = dict(target_sha256=q["SHA"], records=rows, controls=helpers, partial=partial, alternatives=alternatives,
               bindings=bindings(node, *objs[STEP][:2]), boundaries=controls(node),
               wide_control=width_control(node, build),
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"])
    for group in (rows, helpers):
        print(len(group), "bodies", sum(r["raw_equal"] for r in group), "raw",
              sum(len(r.get("relocations", r.get("fields"))) for r in group), "fields", sum(r["placed_equal"] for r in group), "placed")
    print("partial", [(k, v["source_size"], v["target_size"]) for k, v in partial.items()])
    print("deque controls", doc["boundaries"]["deque_cases"])
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, meta poll path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
