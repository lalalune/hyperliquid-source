"""RE-008 #3926. Compare the five-way consensus event sink on node #115."""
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
WINDOW_PREFIX = "node115-re008-event-sink-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, TABLE = 0x4eca000, 0x4eca5cf, 0x91811c
LABELS = {0x918aa9: b"round advance", 0x918aa3: b"status", 0x918a91: b"execution state",
          0x918aa0: b"out", 0x918a8f: b"in"}
EDGES = {
    0x25: TABLE, 0x42: 0x57e7f20, 0x4d: 0x4ec8e80, 0x64: 0x4df83b0,
    0xd0: 0x64df508, 0xe0: 0x4d52430, 0x146: 0x57e82e0, 0x151: 0x4ec9510,
    0x168: 0x4df8940, 0x1cf: 0x4ec8350, 0x256: 0x4ec8170, 0x565: 0x4e40460,
    0x5a5: 0x4df83b0, 0x5bd: 0x4df8940,
    **dict.fromkeys([0xab, 0x12d, 0x1af, 0x21c, 0x2a3, 0x40e, 0x457, 0x49d, 0x4f1,
                     0x52f, 0x58d], 0x64df4a0),
    **dict.fromkeys([0x3fe, 0x447, 0x48d, 0x4e1, 0x51f], 0x4e509c0),
    **dict.fromkeys([0x41e, 0x467, 0x4ad, 0x500, 0x53e], 0x4ec7b10),
    **dict(zip([0x425, 0x46e, 0x4b4, 0x507, 0x545], LABELS, strict=True)),
    **dict.fromkeys([0x595, 0x5c5], 0x63f0a50),
    **dict.fromkeys([0x5ad, 0x5cb], 0x64df4c0),
}
STEMS = {
    0x57e7f20: "7receive", 0x57e82e0: "4send", 0x4ec8e80: "Envelope$GT$9serialize",
    0x4ec9510: "Outgoing$GT$9serialize", 0x4ec8350: "Status$GT$9serialize",
    0x4ec8170: "State$GT$9serialize", 0x4df83b0: "drop_in_place$LT$probe..Envelope",
    0x4df8940: "drop_in_place$LT$probe..Outgoing", 0x4d52430: "serde_json5value8to_value",
    0x4e40460: "5write", 0x4e509c0: "drop_in_place$LT$std..io..error..Error",
    0x4ec7b10: "7shorten", 0x63f0a50: "_Unwind_Resume", 0x64df508: "memcpy",
    0x64df4a0: "_rjem_sdallocx", 0x64df4c0: "panic_in_cleanup", TABLE: ".rodata.event",
    **dict.fromkeys(LABELS, ".rodata."),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def extract(folder):
    funcs = {}
    for file in sorted(folder.glob("probe.probe.*.o")):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                funcs[sym.name] = obj, sym
    obj, sym = funcs["event"]
    sec = obj.get_section(sym["st_shndx"])
    b = sec.data()
    check(sec.name == ".text.event" and not sym["st_value"] and sym["st_size"] == len(b), "event")
    if folder.name in ("swapped", "fallback"):
        return b
    table = obj.get_section_by_name(".rodata.event")
    check(table.data() == bytes(20), "five compiler entries")
    branches = bytearray(20)
    for i, (r, n) in zip(range(0, 20, 4), cert.relocations(obj, table), strict=True):
        check(n == ".text.event" and r["r_offset"] == i and r["r_info_type"] == 2, n)
        struct.pack_into("<i", branches, i, VA+r["r_addend"]-TABLE-i)
    rows, helpers, labels = [], {}, {}
    for (off, dest), (r, name) in zip(sorted(EDGES.items()), cert.relocations(obj, sec), strict=True):
        kind = 2 if dest == TABLE or dest in LABELS else 9 if dest >= 0x6400000 else 4
        check(off == r["r_offset"] and r["r_info_type"] == kind and r["r_addend"] == -4
              and STEMS[dest] in name and b[off:off+4] == bytes(4), (off, name))
        if dest in LABELS:
            labels[dest] = obj.get_section_by_name(name).data()
        if kind == 4 and dest != 0x63f0a50:
            o, s = funcs[name.removeprefix(".text.")]
            helper = o.get_section(s["st_shndx"])
            check(not s["st_value"] and s["st_size"] == helper["sh_size"], name)
            nested = []
            frames = None
            if dest in (0x4df83b0, 0x4df8940, 0x4d52430):
                for rec, label in cert.relocations(o, helper):
                    nested.append((rec["r_offset"], rec["r_info_type"], rec["r_addend"], label))
                key = helper.name.removeprefix(".text.")
                frames = cert.frames(o, key, cert.MAP) if dest != 0x4d52430 else cert.frame_records(o, key)
            info = name, helper.data(), nested, frames
            check(helpers.setdefault(dest, info) == info, "inconsistent helper")
        rows.append(dict(offset=off, width=4, type=kind, addend=-4, symbol=name, endpoint=hex(dest)))
    return b, rows, bytes(branches), labels, helpers, cert.frame_records(obj, "event")


def context(elf, idx, read):
    slots = {0x64e7508: VA, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x6451b88: 0x43e0ae}
    resume = read(0x63f0a50, 6)
    check(resume[:2] == b"\xff\x25", "resume")
    imports = {cert.destination(resume, 0x63f0a50, 2): (7, "_Unwind_Resume"), 0x64df508: (6, "memcpy")}
    for section in (".rela.dyn", ".rela.plt"):
        sec = elf.get_section_by_name(section)
        tab = elf.get_section(sec["sh_link"])
        for a, info, v in struct.iter_unpack("<QQq", sec.data()):
            if a in slots:
                check(info == 8 and slots.pop(a) == v, "RELATIVE")
                print(hex(a), "RELATIVE", hex(v))
            if a in imports:
                name = tab.get_symbol(info >> 32).name
                check(not v and imports.pop(a) == (info & 0xffffffff, name), name)
                print(hex(a), name)
    check(not slots and not imports, "missing dynamic bindings")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, end, callers in [(0x2af77f0, 0x2af8bd3, (0x2af81c6, 0x2af8575)),
                            (0x2e098e0, 0x2e11140, (0x2e09c7e, 0x2e0a35f)),
                            (0x2e19920, 0x2e1a118, (0x2e19b47,))]:
        check(idx[a]["end"] == end, "caller FDE")
        ins = {x.address: x for x in md.disasm(read(a, end-a), a)}
        for pc in callers:
            code = ins[pc].bytes
            check(code[:2] == b"\xff\x15" and cert.destination(code, pc, 2) == 0x64e7508, hex(pc))
            print(hex(a), hex(pc), code.hex())
        if a == 0x2e098e0:
            loc = ins[0x2e0ab42].bytes
            check(cert.destination(loc, 0x2e0ab42, 3) == 0x6451b88 and
                  read(0x6451b90, 8) == struct.pack("<Q", 27) and
                  read(0x43e0ae, 27) == b"node/src/consensus/state.rs", "state location")
            print("state.rs", loc.hex(), read(0x6451b90, 16).hex())
    return md


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    md = context(elf, idx, read)
    text = elf.get_section_by_name(".text")
    check(text["sh_addr"] <= VA < END == idx[VA]["end"] <= text["sh_addr"]+text["sh_size"], "FDE")
    target = read(VA, END-VA)
    instructions = {i.address for i in md.disasm(target, VA)}
    first = extract(folder/"first")
    check(first == extract(folder/"second"), "second build")
    body, rows, branches, labels, helpers, frame = first
    check(labels == LABELS and all(read(k, len(v)) == v for k, v in labels.items()), "strings")
    check(branches == read(TABLE, 20), "jump table")
    for i, (off,) in enumerate(struct.iter_unpack("<i", branches)):
        check(TABLE+off in instructions, "branch")
        print("case", i, hex(TABLE+off))
    print("table", hex(TABLE), branches.hex(), "labels", [(hex(a), v) for a, v in labels.items()])
    prior = json.loads((HERE.parent/"RE-008-node115-concise-cleanup/census.json").read_bytes())
    check(prior["sha256"] == SHA, "concise cleanup")
    baseline = {r["start"]: r for r in prior["records"]}
    for a, (name, b, nested, frames) in sorted(helpers.items()):
        n = idx[a]["end"]-a
        print(hex(a), name, len(b), n, cert.sha(b), cert.sha(read(a, n)))
        if frames is None:
            continue
        ref = baseline[a]
        check(cert.sha(b) == ref["source_body_sha256"] and ref["fde"] == idx[a], "joint build")
        linked = bytearray(b)
        for row, (i, kind, addend, symbol) in zip(ref["relocations"], nested, strict=True):
            dest = int(row["endpoint"], 16)
            check((i, kind, addend) == (row["offset"], row["type"], -4) and
                  symbol.removeprefix(".text.").split("17h")[0] ==
                  row["symbol"].removeprefix(".text.").split("17h")[0], symbol)
            struct.pack_into("<i", linked, i, dest-a-i-4)
            print(hex(a+i), symbol, hex(dest))
        check(linked == read(a, n), "helper placement")
        cert.verify_frame(a, frames, read, idx[a])
    placed = bytearray(body)
    for off, d in EDGES.items():
        check(cert.destination(target, VA, off) == d, hex(off))
        struct.pack_into("<i", placed, off, d-VA-off-4)
    stats = cert.byte_progress.compare(body, target, rows)
    print(hex(VA), len(rows), cert.sha(body), cert.sha(target), stats)
    check(placed == target and stats["relocation_qualified"], "placement")
    cert.verify_frame(VA, frame, read, idx[VA])

    def agrees(b):
        return len(b) == len(body) and cert.byte_progress.compare(body, b, rows)["relocation_qualified"] and all(
            cert.destination(b, VA, i) == d for i, d in EDGES.items())

    check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\xcc"), "bounds")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not agrees(bad), i)
    for mode in ("fallback", "swapped"):
        alt = extract(folder/mode)
        check(len(alt) != len(body) or not cert.byte_progress.compare(alt, target, rows)["relocation_qualified"], mode)
        print(mode, len(alt), cert.sha(alt))
    record = dict(start=VA, end=END, fde=idx[VA], symbol="event", source_offset=0,
                  source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                  comparison=stats, relocations=rows, jump_table_hex=branches.hex())
    report = dict(target_sha256=SHA, records=[record])
    for name, raw in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(raw)
        check((HERE/name).read_bytes() == raw, name)
    print("PASS five-way sink, 1487 low-bit mutations")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    r = records[0]
    check((r["start"], r["end"]) == (VA, END), "builder")
    row = dict(id=WINDOW_PREFIX+"4eca000", component="consensus", target="node115",
               label="Consensus five-way event sink (0x4eca000)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO event sink",
               boundary_basis="Complete #115 .text FDE, five GOT calls and full event STT_FUNC",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", HERE.parent/"RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
