"""MIT. RE-008 #3926. Static JSON row and recursive serializer comparison."""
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
WINDOW_PREFIX = "node115-re008-event-json-row-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PUT, VALUE, WRITER = 0x50e05c0, 0x50a3d90, 0x4e40460
TABLE, COPY, RESUME = 0x919cb8, 0x64df508, 0x63f0a50
SLOTS = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30, 0x64e13d0: 0x5d0e4c0}
LENGTH = {PUT: 933, VALUE: 1842}
STEM = {
    TABLE: ".rodata.", COPY: "memcpy", RESUME: "_Unwind_Resume",
    0x64df480: "_rjem_malloc", 0x64df498: "handle_error", 0x64df4a0: "_rjem_sdallocx",
    0x64e13d0: "write_to_zmij_buffer", 0x4fcd860: "11collect_str17",
    0x50a3510: "27format_escaped_str_contents", 0x50f0580: "io..error..Error",
    0x14c37f0: "5Liner4line", 0x50fbd50: "7decimal17", 0x50fc010: "7decimal17",
    0x5963a10: "do_reserve_and_handle", 0x14cac50: "do_reserve_and_handle",
    PUT: "7records3put17", VALUE: "5value3ser81", WRITER: "11write_event17",
}
EDGES = {
    PUT: {
        0x1e: 0x64df480, 0x66: 0x4fcd860, 0x107: 0x50a3510, 0x151: VALUE,
        0x1d5: 0x50f0580, 0x23f: 0x14c37f0, 0x351: 0x14cac50,
        0x370: 0x64df498, 0x3a1: RESUME,
        **dict.fromkeys([0x89, 0x1c9, 0x1e5, 0x399], 0x64df4a0),
        **dict.fromkeys([0x263, 0x285, 0x2a7, 0x2c9, 0x2eb, 0x30d, 0x32e], 0x5963a10),
    },
    VALUE: {
        0x30: TABLE, 0xea: 0x50fbd50, 0x43b: 0x50fc010, 0x469: COPY, 0x4b5: 0x64e13d0,
        **dict.fromkeys([0x11e, 0x1e8, 0x290], 0x50a3510),
        **dict.fromkeys([0x2b9, 0x2da, 0x304, 0x334, 0x420, 0x549, 0x567, 0x588,
                         0x5a9, 0x5d3, 0x5fa, 0x61e, 0x642, 0x667, 0x68b, 0x6ac,
                         0x6d0, 0x6fd, 0x725], 0x5963a10),
    },
}


def check(test, message):
    if not test:
        raise ValueError(message)


def functions(folder):
    result = {}
    for p in sorted(folder.glob("probe.probe.*.o")):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                sec = obj.get_section(sym["st_shndx"])
                if sec.name in (".text."+sym.name, ".text.unlikely."+sym.name) and not sym["st_value"] and sec.data_size == sym["st_size"]:
                    result[sym.name] = (obj, sec)
    return result


def get(funcs, a):
    name, = [s for s in funcs if STEM[a] in s]
    return name, *funcs[name]


def extract(folder):
    funcs = functions(folder)
    bodies, helpers = {}, {}
    for a in LENGTH:
        name, obj, sec = get(funcs, a)
        b = sec.data()
        check(len(b) == LENGTH[a], (a, len(b)))
        rows = []
        for (off, dst), (rel, label) in zip(sorted(EDGES[a].items()), cert.relocations(obj, sec), strict=True):
            kind = 2 if dst == TABLE else 9 if dst in SLOTS or dst == COPY else 4
            check((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                  and STEM[dst] in label and b[off:off+4] == bytes(4), (off, label))
            rows.append(dict(offset=off, width=4, symbol=label, type=kind, addend=-4, endpoint=hex(dst)))
            if dst == TABLE:
                check(label == ".rodata."+name, label)
            elif dst == VALUE:
                check(label.removeprefix(".text.") == get(funcs, VALUE)[0], label)
            elif kind == 4 and dst != RESUME:
                key = label.removeprefix(".text.")
                o, h = funcs[key]
                sites = [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r, _ in cert.relocations(o, h)]
                item = (key, h.data(), sites)
                check(helpers.setdefault(dst, item) == item, label)
        frames = cert.frame_records(obj, name) if a == PUT else cert.frames(obj, name, cert.MAP)
        bodies[a] = name, b, rows, frames
    name, obj, _ = get(funcs, VALUE)
    table = obj.get_section_by_name(".rodata."+name)
    check(table.data() == bytes(24), "six slots")
    jumps = bytearray(24)
    for i, (r, label) in zip(range(0, 24, 4), cert.relocations(obj, table), strict=True):
        check(label == ".text."+name and (r["r_info_type"], r["r_offset"]) == (2, i), label)
        struct.pack_into("<i", jumps, i, VALUE+r["r_addend"]-TABLE-i)
    return bodies, helpers, jumps, get(funcs, WRITER)[2].data()


def analyze(a, item, target, fde, read, offset):
    name, body, rows, frames = item
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(target, a))
    check(sum(i.size for i in ins) == LENGTH[a] == fde["end"]-a, "decode")
    fields = {i.address+i.size-a-4 for i in ins if i.mnemonic == "call" or "rip" in i.op_str}
    local = {i.address+i.size-a-4 for i in ins if i.mnemonic == "call" and i.op_str == hex(a)}
    check(fields == EDGES[a].keys() | local, "edge set")
    check(local == ({0x97, 0x235, 0x51f} if a == VALUE else set()), local)
    if local:
        print("recursive calls", [hex(a+i-1) for i in sorted(local)])
    linked = bytearray(body)
    for pos, dst in sorted(EDGES[a].items()):
        check(cert.destination(target, a, pos) == dst, pos)
        struct.pack_into("<i", linked, pos, dst-a-pos-4)
        print(hex(a+pos), target[pos:pos+4].hex(), STEM[dst], hex(dst))
    stats = cert.byte_progress.compare(body, target, rows)
    print(hex(a), len(ins), "instructions", len(rows), "placements", cert.sha(body), cert.sha(target), stats)
    check(linked == target and stats["relocation_qualified"], "full body")
    cert.verify_frame(a, frames, read, fde)

    def matches(data):
        return (len(data) == len(body) and cert.byte_progress.compare(body, data, rows)["relocation_qualified"]
                and all(cert.destination(data, a, pos) == dst for pos, dst in EDGES[a].items()))

    check(matches(target) and not matches(target[:-1]) and not matches(target+b"\xcc"), "bounds")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not matches(bad), (a, i))
    return dict(start=a, end=fde["end"], fde=fde, symbol=name, source_offset=offset,
                source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                comparison=stats, relocations=rows)


def check_chain(shared, records, code, read, idx):
    """Use the control build to check the producer side of the row boundary."""
    sink = json.loads((HERE.parent/"RE-008-node115-event-sink/census.json").read_bytes())
    writer = json.loads((HERE.parent/"RE-008-node115-event-writer/census.json").read_bytes())
    check(sink["target_sha256"] == writer["target_sha256"] == SHA, "references")
    chain = [(sink["records"][0], "event", WRITER, 0x565),
             (writer["records"][0], get(shared, WRITER)[0], PUT, 0x1a6),
             (records[0], get(shared, PUT)[0], VALUE, 0x151)]
    for record, name, child, site in chain:
        a = record["start"]
        obj, sec = shared[name]
        data = sec.data()
        check(cert.sha(data) == record["source_body_sha256"] and idx[a] == record["fde"], name)
        linked = bytearray(data)
        for (r, label), row in zip(cert.relocations(obj, sec), record["relocations"], strict=True):
            pos = row["offset"]
            check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (pos, row["type"], -4), label)
            dst = int(row["endpoint"], 16)
            if pos == site:
                check(dst == child and label.removeprefix(".text.") == get(shared, child)[0], "chain edge")
            elif not row["symbol"].startswith(".rodata."):
                check(label.removeprefix(".text.").split("17h")[0] ==
                      row["symbol"].removeprefix(".text.").split("17h")[0], label)
            struct.pack_into("<i", linked, pos, dst-a-pos-4)
        check(linked == code(a) and linked[site-1] == 0xe8 and cert.destination(linked, a, site) == child,
              "control caller")
        print("shared", hex(a), len(data), cert.sha(data), len(record["relocations"]), hex(a+site-1), hex(child))
        cert.verify_frame(a, cert.frame_records(obj, name), read, idx[a])


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    def code(a):
        text = elf.get_section_by_name(".text")
        check(text["sh_addr"] <= a < idx[a]["end"] <= text["sh_addr"]+text["sh_size"], a)
        return read(a, idx[a]["end"]-a)

    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {r["r_offset"]: r["r_addend"] for r in dyn.iter_relocations()
             if r["r_info_type"] == 8 and r["r_offset"] in SLOTS}
    check(slots == SLOTS, "RELATIVE")
    print("RELATIVE", [(hex(a), hex(b)) for a, b in sorted(slots.items())])
    stub = read(RESUME, 6)
    check(stub[:2] == b"\xff\x25", "resume stub")
    for section, addr, kind, name in [(dyn, COPY, 6, "memcpy"),
                                      (elf.get_section_by_name(".rela.plt"),
                                       cert.destination(stub, RESUME, 2), 7, "_Unwind_Resume")]:
        r, = [r for r in section.iter_relocations() if r["r_offset"] == addr]
        check(r["r_info_type"] == kind and not r["r_addend"] and
              elf.get_section(section["sh_link"]).get_symbol(r["r_info_sym"]).name == name, name)
        print(name, hex(addr), kind)
    prior = json.loads((HERE.parent/"RE-008-node115-event-writer/census.json").read_bytes())
    rec, = prior["records"]
    caller = code(WRITER)
    check(prior["target_sha256"] == SHA and rec["fde"] == idx[WRITER] and
          rec["target_body_sha256"] == cert.sha(caller) and caller[0x1a5] == 0xe8 and
          cert.destination(caller, WRITER, 0x1a6) == PUT, "writer")
    print("writer", hex(WRITER+0x1a5), caller[0x1a5:0x1aa].hex(), hex(PUT))
    first = extract(folder/"first")
    check(first == extract(folder/"second"), "two builds")
    bodies, helpers, jumps, writer = first
    print("writer lengths", len(writer), len(caller))
    targets = [TABLE+v for v, in struct.iter_unpack("<i", jumps)]
    check(jumps == read(TABLE, 24) and targets == [
        0x50a3dcd, 0x50a3ecc, 0x50a3e59, 0x50a3e83, 0x50a3df4, 0x50a3f05], "table")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    check(set(targets) <= {i.address for i in md.disasm(code(VALUE), VALUE)}, "table boundaries")
    print("dispatch", hex(TABLE), jumps.hex(), [hex(i) for i in targets])
    check(helpers[0x14cac50] == helpers[0x5963a10], "split reserve")
    for a, (_, b, sites) in sorted(helpers.items()):
        ref = code(a)
        fixed = {i for p, kind, add in sites for i in range(p, p+4)}
        diff = [hex(i) for i, (x, y) in enumerate(zip(b, ref)) if x != y and i not in fixed]
        if a != 0x14c37f0:
            check(len(b) == len(ref) and diff == (["0x115", "0x116"] if a == 0x50fc010 else []), (a, diff))
        if a == 0x50fc010:
            # Unsigned RAX > 20 and RAX >= 21 select the same branch.
            x, y = ref[0x112:0x118], b[0x112:0x118]
            check(x.hex() == "4883f8147710" and y.hex() == "4883f8157310", "unsigned bound")
            for v in (0, 19, 20, 21, (1 << 64)-1):
                check((v > x[3]) == (v >= y[3]), "unsigned boundary")
            print("unsigned bound", hex(a+0x112), x.hex(), y.hex(), "branch", hex(a+0x128))
        print("helper", hex(a), len(b), len(ref), cert.sha(b), cert.sha(ref),
              "outside RELA", diff if len(b) == len(ref) else "unequal extents")
    raw = b""
    records = []
    for a in LENGTH:
        records.append(analyze(a, bodies[a], code(a), idx[a], read, len(raw)))
        raw += bodies[a][1]
    newline = get(functions(folder/"newline"), PUT)[2].data()
    original = bodies[PUT][1]
    check(original[0x22c] == 10 and newline == original[:0x22c]+b"\r"+original[0x22d:], "newline")
    print("LF to CR", hex(PUT+0x22c), cert.sha(newline))
    shared = functions(folder/"shared")
    check_chain(shared, records, code, read, idx)
    wrong = get(shared, VALUE)[2].data()
    check(len(wrong) == LENGTH[VALUE] and wrong[0xe9:0xeb] == b"\xff\x15"
          and bodies[VALUE][1][0xe9] == 0xe8, "shared decimal control")
    check(get(shared, PUT)[2].data() == original, "unchanged row")
    print("shared decimal", len(wrong), cert.sha(wrong), "indirect call at +0xe9")
    report = dict(target_sha256=SHA, records=records)
    for filename, content in [("bodies.bin", raw), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/filename).write_bytes(content)
        check((HERE/filename).read_bytes() == content, filename)
    print("PASS two builds, 47 fields, 2775 mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    rows = []
    for i, (a, rec) in enumerate(zip(LENGTH, records, strict=True)):
        check((rec["start"], rec["end"]) == (a, a+LENGTH[a]), "bounds")
        rows.append(dict(
            id=WINDOW_PREFIX+f"{a:x}", component="foundation", target="node115",
            dependency="vendored-crates" if a == VALUE else None,
            label=("Recursive serde_json Value serializer (0x50a3d90)" if a == VALUE else
                   "JSON line emission for timestamped consensus events (0x50e05c0)"),
            start=a, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=rec["source_offset"], length=LENGTH[a],
                        body_sha256=rec["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO, specialized serde_json and itoa",
            boundary_basis="Complete #115 .text FDE and full STT_FUNC, event writer call chain",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=rows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", HERE.parent/"RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
