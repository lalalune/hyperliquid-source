"""RE-008 #3926. Full state row builder, with four immediate helper comparisons."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = HERE.parent / "RE-008-node115-heartbeat-order/census.py"
spec = importlib.util.spec_from_file_location("heartbeat", base)
hb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hb)
check, endpoint, sha = hb.check, hb.endpoint, hb.sha
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END = 0x4d54540, 0x4d546b3
WINDOW_PREFIX = "node115-re008-state-row-order-"
# Ordered by object relocation offset. Direct ends are entry VAs or the resume PLT stub.
SITES = {
    VA: [(0x5b9fda0, "SpecFromIter"), (0x5b2cb80, "dedup_by"), (0x5164160, "BTreeMap"),
         (0x58091e0, "shrink_to"), (0x53efc20, "insertion_sort_shift_left"),
         (0x64eb258, "driftsort_main"), (0x64df4a0, "_rjem_sdallocx"), (0x63f0a50, "_Unwind_Resume")],
    0x5b2cb80: [],
    0x5164160: [(0x5adb860, "SpecFromIter"), (0x64df480, "_rjem_malloc"), (0x4ce78e0, "append"),
                (0x64df4a0, "_rjem_sdallocx"), (0x53efc20, "insertion_sort_shift_left"),
                (0x64df490, "handle_alloc_error"), (0x64ebad8, "driftsort_main"),
                (0x64df4a0, "_rjem_sdallocx"), (0x63f0a50, "_Unwind_Resume")],
    0x58091e0: [(0x64df508, "memcpy"), (0x64df508, "memcpy"), (0x64df568, "memmove"),
                (0x64df588, "_rjem_realloc"), (0x64df498, "handle_error"),
                (0x64df4a0, "_rjem_sdallocx"), (0x57bf9a0, "Guard"), (0x63f0a50, "_Unwind_Resume")],
    0x53efc20: [(0x64dfb50, "memcmp")],
}
SLOTS = {0x64eb258: 0x4f3e5f0, 0x64df4a0: 0x635de30, 0x64df480: 0x6355830,
         0x64df490: 0x141e251, 0x64ebad8: 0x4f3f800, 0x64df588: 0x635a7a0, 0x64df498: 0x141e264}
IMPORTS = {0x64df508: "memcpy", 0x64df568: "memmove", 0x64dfb50: "memcmp"}


def build(folder):
    objs = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("query.query.*.o")]
    funcs = {s.name: (o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    n, = [n for n in funcs if "4sort9normalize17h" in n]
    _, rows = hb.extract(funcs, n)
    if folder.name == "keep_first":
        helper, = [name for name in funcs if "dedup_by" in name]
        return funcs, {VA: n}, {VA: hb.extract(funcs, n), 0x5b2cb80: hb.extract(funcs, helper)}
    names = {a: r["symbol"] for (a, _), r in zip(SITES[VA], rows) if a in SITES or a == 0x5b9fda0}
    names[VA] = n
    return funcs, names, {a: hb.extract(funcs, k) for a, k in names.items()}


def run(folder, write):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target SHA")
    elf = ELFFile(io.BytesIO(data))
    print("RE-008 #3926 Linux x86-64 node #115", SHA)

    def read(a, size):
        off, = elf.address_offsets(a, size)
        return data[off:off+size]

    idx = {r["start"]: r for r in hb.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    check(idx[VA]["end"] == END and idx[0x2e11b00]["end"] == 0x2e13c3a, "boundaries")
    call = read(0x2e132ab, 18)
    loc = read(0x2e12d53, 7)
    check(call[:14].hex() == "488d7c2460488db424f0000000e8" and endpoint(call, 0x2e132ab, 14) == VA,
          "caller")
    check(loc[:3].hex() == "488d0d" and endpoint(loc, 0x2e12d53, 3) == 0x6451b70 and
          read(0x6451b78, 16) == struct.pack("<QII", 27, 495, 13) and
          read(0x43e0ae, 27) == b"node/src/consensus/state.rs", "Location")
    print("0x2e132ab", call.hex(), "0x2e12d53", loc.hex(), "node/src/consensus/state.rs 495:13")
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {**SLOTS, 0x6451b70: 0x43e0ae}
    for a, info, val in struct.iter_unpack("<QQq", rel.data()):
        if a in slots:
            check(info == 8 and slots.pop(a) == val, hex(a))
            print(hex(a), "RELATIVE", hex(val))
    check(not slots, slots)
    imports = dict(IMPORTS)
    for section in (rel, elf.get_section_by_name(".rela.plt")):
        symbols = elf.get_section(section["sh_link"])
        if section.name == ".rela.plt":
            plt = read(0x63f0a50, 6)
            check(plt[:2] == b"\xff\x25", "resume stub")
            imports[endpoint(plt, 0x63f0a50, 2)] = "_Unwind_Resume"
        for a, info, val in struct.iter_unpack("<QQq", section.data()):
            if a in imports:
                name = symbols.get_symbol(info >> 32).name
                check(info & 0xffffffff == (6 if a in IMPORTS else 7) and not val and
                      imports.pop(a) == name, name)
                print(hex(a), name)
    check(not imports, imports)
    funcs, names, builds = build(folder/"first")
    other, other_names, second = build(folder/"second")
    check(names == other_names and builds == second, "second build")
    check([r["offset"] for r in builds[VA][1]] ==
          [0x4a, 0x72, 0xb4, 0xe7, 0x11b, 0x12e, 0x167, 0x16f], "call positions")
    insertion = builds[0x5164160][1][4]["symbol"]
    for table in (funcs, other):
        obj, sym = table[insertion]
        direct, alias = table[names[0x53efc20]]
        check(obj is direct and all(sym[k] == alias[k] for k in ("st_shndx", "st_value", "st_size")),
              "both insertion sort symbols")
    print("shared insertion sort section", insertion, names[0x53efc20])
    unwind = hb.compare_unwind(funcs[names[VA]][0], names[VA], idx[VA], read)
    check(unwind == hb.compare_unwind(other[names[VA]][0], names[VA], idx[VA], read), "second CFI")
    print("unwind", unwind)
    controls = {}
    for variant, a in [("lower", VA), ("flat", 0x5164160)]:
        _, _, ctrl = build(folder/variant)
        b, rows = ctrl[a]
        t = read(a, idx[a]["end"]-a)
        check(len(b) == len(t), variant)
        stats = hb.byte_progress.compare(b, t, rows)
        check(not stats["relocation_qualified"], variant)
        controls[variant] = dict(source_sha256=sha(b), comparison=stats)
        print(variant, hex(a), controls[variant])
    _, _, keep = build(folder/"keep_first")
    b = keep[0x5b2cb80][0]
    check(len(b) == 256 and len(keep[VA][0]) == 608, "dedup control")
    controls["keep_first"] = dict(length=len(b), source_sha256=sha(b), builder_length=len(keep[VA][0]))
    print("keep_first", hex(0x5b2cb80), controls["keep_first"])
    a = 0x5b9fda0
    b = builds[a][0]
    t = read(a, idx[a]["end"]-a)
    check(len(b) != len(t), "projection changed")
    print("unmatched", hex(a), len(b), sha(b), len(t), sha(t))
    records, bodies = [], bytearray()
    for a, sites in SITES.items():
        b, rows = builds[a]
        end = idx[a]["end"]
        check(text["sh_addr"] <= a < end == a+len(b) <= text["sh_addr"]+text["sh_size"], "extent")
        t = read(a, len(b))
        placed = bytearray(b)
        for row, (dest, stem) in zip(rows, sites, strict=True):
            off = row["offset"]
            kind = 9 if dest in SLOTS or dest in IMPORTS else 4
            check(stem in row["symbol"] and row["type"] == kind and row["addend"] == -4
                  and b[off:off+4] == bytes(4) and endpoint(t, a, off) == dest, row)
            if kind == 4 and dest != 0x63f0a50:
                check(dest in idx, "missing callee")
            struct.pack_into("<i", placed, off, dest-4-a-off)
            row["endpoint"] = hex(dest)
            print(hex(a+off), kind, row["symbol"], hex(dest))
        stats = hb.byte_progress.compare(b, t, rows)
        check(placed == t and stats["relocation_qualified"], stats)
        print(hex(a), hex(end), names[a], sha(b), sha(placed), stats)

        def agrees(candidate):
            return len(candidate) == len(b) and hb.byte_progress.compare(b, candidate, rows)[
                "relocation_qualified"] and all(endpoint(candidate, a, r["offset"]) == d
                                               for r, (d, _) in zip(rows, sites))

        check(agrees(t) and not agrees(t[:-1]) and not agrees(t+b"\xcc"), "bounds")
        for i in range(len(t)):
            bad = bytearray(t)
            bad[i] ^= 1
            check(not agrees(bad), i)
        records.append(dict(start=a, end=end, fde=idx[a], symbol=names[a], source_offset=len(bodies),
                            relocations=rows, comparison=stats, source_body_sha256=sha(b),
                            target_body_sha256=sha(t)))
        bodies.extend(b)
    report = dict(target_sha256=SHA, records=records, builder_unwind=unwind, controls=controls)
    for name, raw in [("bodies.bin", bodies), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("PASS state row builder and four helper comparisons,", len(bodies), "low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    r = records[0]
    check((r["start"], r["end"]) == (VA, END), "builder")
    row = dict(id=WINDOW_PREFIX+"4d54540", component="consensus", target="node115",
               label="Consensus state row ordering and storage selection (0x4d54540)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO state row builder",
               boundary_basis="Complete #115 .text FDE, state.rs parent and full normalize STT_FUNC",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
