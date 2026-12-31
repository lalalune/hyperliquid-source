"""RE-008 #3926. Follow reason and time from their consensus callers."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re008-change-time-"
TIME, REASON, CLIENT, CHANGE = 0x51112f0, 0x5112bb0, 0x4ec9b90, 0x4ec9310
DATE, CAUSE, INSERT, DROP = 0x51040f0, 0x4ec9dc0, 0x4ef0f40, 0x50f0750
FIELD = "SerializeStruct$GT$15serialize_field"
ITEMS = {TIME: ("time", 609, CLIENT, 1), REASON: ("reason", 586, CHANGE, 2)}
ALLOC, FREE, FAIL, COPY, RESUME = 0x64df480, 0x64df4a0, 0x64df498, 0x64df508, 0x63f0a50
RELATIVE = {ALLOC: 0x6355830, FREE: 0x635de30, FAIL: 0x141e264, 0x64e0b08: 0x5c54800,
            0x64e1158: 0x1628bc0, 0x64e1160: 0x162a760, 0x64df6a0: 0x1680c30,
            0x64df6f0: 0x1680500, 0x64e6440: 0x5c558a0, 0x64e6448: 0x5c55a00,
            0x64df4c0: 0x1680cab, 0x64a1558: 0x4313e9}
STEMS = {ALLOC: "_rjem_malloc", FREE: "_rjem_sdallocx", FAIL: "handle_error", COPY: "memcpy",
         RESUME: "_Unwind_Resume", 0x64e0b08: "Error6syntax", DATE: "11collect_str",
         CAUSE: "cons..Reason", INSERT: "11insert_full", DROP: "drop_in_place$LT$serde_json..value..Value",
         0x64e1158: "NaiveDate$", 0x64e1160: "NaiveTime$", 0x64df6a0: "unwrap_failed",
         0x5963a10: "do_reserve_and_handle", 0x64df6f0: "fmt5write"}
TOKEN = b"$serde_json::private::RawValue"
LITERALS = {0x455fd0: TOKEN[14:], 0x4536b0: TOKEN[:16], 0x91b2ae: b"Error",
            0x91c279: b"a Display implementation returned an error unexpectedly",
            0x918a0c: b"prev_round", 0x9188f1: b"round", 0x918a16: b"reason", 0x459e8c: b"time",
            0x918a5f: b"txs", 0x918a62: b"proof_len", 0x918a6b: b"txs_len"}
CALLERS = {
    CLIENT: [0x64e6440, 0x9188f1, 0x5113050, 0x459e8c, TIME, 0x918a5f, 0x5111a00, 0x918a62,
             0x5110f70, 0x918a6b, 0x5110f70],
    CHANGE: [0x64e6440, 0x918a0c, 0x5113050, 0x9188f1, 0x5113050, 0x918a16, REASON],
}
TAIL = [0x4e50b60, 0x4e4e020, FREE, 0x64e6448, FREE, RESUME, 0x4e51000, RESUME, 0x64df4c0]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def content(o, r):
    sym = o.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    sec = o.get_section(sym["st_shndx"])
    pos = sym["st_value"]
    return sec, sec.data()[pos:pos+(sym["st_size"] or sec["sh_size"])]


def functions(folder):
    result = {}
    for path in sorted(folder.glob("outer.libcons.cons.*.o")):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in o.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                s = o.get_section(sym["st_shndx"])
                if s.name == ".text."+sym.name:
                    check(sym.name not in result and not sym["st_value"] and
                          s["sh_size"] == sym["st_size"], sym.name)
                    result[sym.name] = o, s
    return result


def compare(a, pair, goals, read, idx, log=False):
    o, s = pair
    b = s.data()
    check(idx[a]["end"] == a+len(b), (hex(a), len(b)))
    target = read(a, len(b))
    placed = bytearray(b)
    links = []
    for (r, label), dest in zip(cert.relocations(o, s), goals, strict=True):
        p, k = r["r_offset"], r["r_info_type"]
        check(k in (2, 4, 9) and r["r_addend"] == -4 and b[p:p+4] == bytes(4), label)
        if dest in STEMS:
            check(STEMS[dest] in label and k == (9 if dest in RELATIVE or dest == COPY else 4), label)
        if dest in LITERALS:
            data = LITERALS[dest]
            check(k == 2 and content(o, r)[1][:len(data)] == read(dest, len(data)) == data, label)
        struct.pack_into("<i", placed, p, dest-a-p-4)
        links.append(dict(offset=p, type=k, width=4, addend=-4, symbol=label, endpoint=hex(dest)))
        if log:
            print("operand", hex(a+p), k, target[p:p+4].hex(), hex(dest), label)
    stats = cert.byte_progress.compare(b, target, links)
    check(placed == target and stats["relocation_qualified"], (hex(a), stats))
    print("placed", hex(a), len(b), "raw", stats["raw_equal_bytes"],
          "fixed", stats["equal_non_relocation_bytes"], len(links), cert.sha(b), cert.sha(target))
    if a in ITEMS or a == DATE:
        cert.verify_frame(a, cert.frame_records(o, s.name[6:]), read, idx[a])
    return dict(start=a, end=a+len(b), symbol=s.name[6:], fde=idx[a],
                source_body_sha256=cert.sha(b), target_body_sha256=cert.sha(target),
                comparison=stats, relocations=links)


def tables(funcs, pair, read, idx, dyn):
    o, s = pair
    refs = list(cert.relocations(o, s))
    sec, loc = content(o, refs[5][0])
    (p, _), = cert.relocations(o, sec)
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/string.rs"
    print("location", loc.hex(), read(0x64a1558, 24).hex(), path)
    check(loc == read(0x64a1558, 24) == struct.pack("<QQII", 0, len(path), 2916, 14)
          and p["r_offset"] == p["r_addend"] == 0 and p["r_info_type"] == 1
          and content(o, p)[1][:len(path)] == read(0x4313e9, len(path)) == path, "Location")
    todo = [(o, refs[0][0], 0x64a1528, [0x50ee880, 0x4fcd650, 0x4fcd540, 0x4f2cdb0]),
            (o, refs[4][0], 0x64a19b0, [0x4fcd370])]
    seen = {}
    while todo:
        obj, ref, a, slots = todo.pop()
        sec, raw = content(obj, ref)
        expected = (0, 24, 8, 0, 0, 0) if len(slots) == 4 else (0, 0, 1, 0)
        check(raw == struct.pack("<"+"Q"*len(expected), *expected) == read(a, len(raw)), hex(a))
        offsets = [0, 24, 32, 40] if len(slots) == 4 else [24]
        for (r, name), off, dest in zip(cert.relocations(obj, sec), offsets, slots, strict=True):
            check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, 1, 0)
                  and dyn[a+off] == dest, hex(a+off))
            name = name.removeprefix(".text.")
            print("vtable", hex(a+off), hex(dest), name)
            check(seen.setdefault(dest, name) == name, name)
            if a == 0x649f870 and off == 40:
                continue
            goals = {0: [FREE], 24: [COPY, 0x5963a10], 32: [0x5963a10], 40: [0x649f870, 0x64df6f0]}[off]
            if a == 0x64a19b0:
                goals = [0x91b2ae]
            compare(dest, funcs[name], goals, read, idx, True)
            if off == 40:
                sub, method = funcs[name]
                next_ref, _ = next(cert.relocations(sub, method))
                todo.append((sub, next_ref, 0x649f870, [0x4f32a80, 0x4eff4e0, 0x4eff3d0, dest]))


def matches(b, links, a, target):
    placed = bytearray(b)
    for r in links:
        p = r["offset"]
        if placed[p:p+4] != bytes(4):
            return False
        struct.pack_into("<i", placed, p, int(r["endpoint"], 16)-a-p-4)
    return placed == target


def field(funcs, a):
    _, _, parent, index = ITEMS[a]
    stem = "ClientBlock" if parent == CLIENT else "Change"
    caller, = [v for n, v in funcs.items() if stem+"$GT$9serialize17" in n]
    names = [n.removeprefix(".text.") for r, n in cert.relocations(*caller) if FIELD in n]
    return caller, funcs[names[index]]


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == cert.SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", cert.SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {v["start"]: v for v in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")

    def read(a, size):
        off, = elf.address_offsets(a, size)
        return data[off:off+size]

    dyn = {}
    for name in (".rela.dyn", ".rela.plt"):
        sec = elf.get_section_by_name(name)
        tab = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            dyn[r["r_offset"]] = (r["r_addend"] if r["r_info_type"] == 8 else
                                  (r["r_info_type"], tab.get_symbol(r["r_info_sym"]).name))
    check(RELATIVE.items() <= dyn.items() and dyn[COPY] == (6, "memcpy"), "dynamic")
    plt = read(RESUME, 6)
    slot = cert.destination(plt, RESUME, 2)
    check(plt[:2] == b"\xff\x25" and dyn[slot] == (7, "_Unwind_Resume"), "PLT")
    print("GOT", [(hex(k), hex(v)) for k, v in RELATIVE.items()], dyn[COPY], hex(slot), dyn[slot])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, pc, dest in [(CLIENT, 0x4ec9c66, TIME), (CHANGE, 0x4ec9408, REASON),
                        (0x4ec8c00, 0x4ec8d24, TIME)]:
        ins = {i.address: i for i in md.disasm(read(a, idx[a]["end"]-a), a)}
        op = ins[pc].bytes
        check(op[0] == 0xe8 and cert.destination(op, pc, 1) == dest, hex(pc))
        print("xref", hex(a), hex(pc), op.hex(), hex(dest))
    check(read(0x4ec8d0e, 7) == bytes.fromhex("498d8ed8000000") and
          cert.destination(read(0x4ec8d15, 7), 0x4ec8d15, 3) == 0x459e8c, "log time")

    rows, blob = [], bytearray()
    for mode in ("first", "second", "helpers", "bare"):
        print(mode)
        funcs = functions(folder/mode)
        shared = {}
        for i, (a, (key, size, parent, _)) in enumerate(ITEMS.items()):
            caller, pair = field(funcs, a)
            b = pair[1].data()
            if mode == "bare":
                print(key, len(b), cert.sha(b))
                check(len(b) == 833 if a == TIME else cert.sha(b) == rows[i]["source_body_sha256"], key)
                continue
            if mode != "helpers":
                compare(parent, caller, CALLERS[parent]+TAIL, read, idx, mode == "first")
            else:
                print("caller length", hex(parent), len(caller[1].data()))
            check(text["sh_addr"] <= a < a+size <= text["sh_addr"]+text["sh_size"] and
                  len(b) == size and read(a+size, 1) == b"\xcc", "extent")
            goals = [FAIL, ALLOC, COPY, FREE, DATE if a == TIME else CAUSE, FREE, INSERT, DROP,
                     0x455fd0, 0x4536b0, 0x64e0b08, FAIL, FREE, RESUME]
            rec = compare(a, pair, goals, read, idx, True)
            for r, d in zip(rec["relocations"], goals):
                if d in (DATE, CAUSE, INSERT, DROP):
                    name = r["symbol"].removeprefix(".text.")
                    check(shared.setdefault(d, name) == name, name)
            if mode == "first":
                rec["source_offset"] = len(blob)
                rows.append(rec)
                blob.extend(b)
                mask = {p for r in rec["relocations"] for p in range(r["offset"], r["offset"]+4)}
                target = read(a, size)
                links = rec["relocations"]
                check(matches(b, links, a, target) and not matches(b, links, a, target[:-1])
                      and not matches(b, links, a, target+b"\xcc"), key)
                swapped = [dict(r) for r in links]
                swapped[8]["endpoint"], swapped[9]["endpoint"] = swapped[9]["endpoint"], swapped[8]["endpoint"]
                check(not matches(b, swapped, a, target), "token swap")
                for p in range(size):
                    bad = bytearray(target)
                    bad[p] ^= 1
                    check(not matches(b, links, a, bad) and (all(bad[j] == b[j] for j in range(size) if j not in mask)
                                             == (p in mask)), p)
                print("mutations rejected after placement", size, "mask only misses", len(mask))
            else:
                check(rec["source_body_sha256"] == rows[i]["source_body_sha256"], key)
                if mode == "second":
                    check(rec == {k:v for k,v in rows[i].items() if k != "source_offset"}, key)
        if mode == "bare":
            continue
        for d, name in shared.items():
            obj, s = funcs[name]
            print("nested", hex(d), len(s.data()), idx[d]["end"]-d, cert.sha(s.data()))
        date = funcs[shared[DATE]]
        compare(DATE, date, [0x64a1528, 0x64e1158, 0x64e1160, 0x91c279, 0x64a19b0, 0x64a1558,
                             0x64df6a0, FREE, RESUME], read, idx, True)
        if mode != "second":
            tables(funcs, date, read, idx, dyn)
        if mode == "helpers":
            prior = HERE.parent/"RE-008-node115-serde-json-newtype-variant/records.json"
            old = json.loads(prior.read_bytes())
            check(old["target_sha256"] == cert.SHA, "prior target")
            for d in (INSERT, DROP):
                r, = [v for v in old["records"] if v["start"] == d]
                pair = funcs[shared[d]]
                check(cert.sha(pair[1].data()) == r["source_body_sha256"], shared[d])
                goals = {
                    INSERT: [0x4522f0, 0x4511c0, 0x4ecead0, 0x4ecead0, 0x649ed78, 0x64df9f8, FREE,
                             0x64e1100, 0x5963650, 0x5963650, 0x64e1108, 0x649e948, 0x64df620,
                             0x649eb08, 0x649eb20, 0x649ed48, 0x64df520, 0x649e990, 0x64df620,
                             0x649ed18, 0x64df848, 0x649ec40, 0x649ed30, 0x649e8e8, 0x64df520,
                             0x649e978, 0x64df848, FAIL, 0x4e522d0, 0x64df4c0, 0x4e50b60, 0x64df4c0,
                             0x4e50b60, FREE, RESUME, 0x64df4c0],
                    DROP: [0x5b1ca90, FREE, 0x5b4f6a0, FREE, 0x649e8b8, 0x649ea60, 0x64df520,
                           0x50eeac0, 0x64df4c0, 0x5b1ca90, FREE, RESUME, 0x64df4c0],
                }[d]
                compare(d, pair, goals, read, idx, True)
    census = json.dumps(dict(target_sha256=cert.SHA, records=rows), indent=2, sort_keys=True)+"\n"
    for name, payload in [("census.json", census.encode()), ("bodies.bin", blob)]:
        if write:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, name)
    print("PASS time and reason")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, (a, r) in enumerate(zip(ITEMS, records, strict=True)):
        key, size, *_ = ITEMS[a]
        check((r["start"], r["end"]) == (a, a+size), "extent")
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="foundation",
                            dependency="vendored-crates", target="node115",
                            label=f"serde_json consensus JSON value field {key} ({a:#x})",
                            start=a, end=a+size, target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=size, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 serde_json SerializeStruct",
                            boundary_basis="Complete #115 .text FDE with consensus caller and STT_FUNC",
                            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", ROOT/"research/work-items/RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
