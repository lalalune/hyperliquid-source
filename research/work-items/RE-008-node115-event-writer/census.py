"""MIT. RE-008 #3926. Clocked writer for consensus events, node #115."""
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
PACKETS = ROOT/"research/work-items"
WINDOW_PREFIX = "node115-re008-event-writer-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END = 0x4e40460, 0x4e406e2
CALLER = 0x4eca000
SLOTS = {0x64e0990: 0x1629690, 0x64e0f80: 0x1546570, 0x64df4a0: 0x635de30,
         0x64e0020: 0x14c3b30, 0x64e0f88: 0x64ffe50, 0x64df4c0: 0x1680cab}
EDGES = {
    0x1c: (0x64e0990, "3Utc3now"), 0xa1: (0x64e0f80, "6Writer6rolled"),
    0xd7: (0x64df4a0, "_rjem_sdallocx"), 0x12b: (0x64e0020, "5Liner3new"),
    0x133: (0x4e507b0, "drop_in_place$LT$base..records..Liner"),
    0x1a6: (0x50e05c0, "7records3put"), 0x1ca: (0x64e0f88, "7metrics5FLUSH"),
    0x1de: (0x14c3950, "5Liner4file"), 0x1e6: (0x1533e80, "9flush_buf"),
    0x1fa: (0x14c4d00, "io..error..Error$GT$"),
    **dict.fromkeys([0x207, 0x25e, 0x270], (0x4e50b60, "drop_in_place$LT$serde_json..value..Value")),
    0x278: (0x63f0a50, "_Unwind_Resume"), 0x27e: (0x64df4c0, "panic_in_cleanup"),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def extract(folder):
    funcs = {}
    for file in sorted(folder.glob("probe.probe.*.o")):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                funcs[s.name] = obj, s

    def get(name):
        obj, sym = funcs[name]
        sec = obj.get_section(sym["st_shndx"])
        check(sec.name == ".text."+name and not sym["st_value"] and sym["st_size"] == sec.data_size, name)
        return obj, sec

    name, = [k for k in funcs if "11write_event17h" in k]
    obj, sec = get(name)
    body = sec.data()
    if folder.name in ("direct", "no_flag"):
        return body
    rows, helpers = [], {}
    for (off, (dest, stem)), (r, label) in zip(EDGES.items(), cert.relocations(obj, sec), strict=True):
        kind = 9 if dest in SLOTS else 4
        check(stem in label and r["r_info_type"] == kind and r["r_addend"] == -4
              and r["r_offset"] == off and body[off:off+4] == bytes(4), label)
        rows.append(dict(offset=off, width=4, symbol=label, type=kind, addend=-4, endpoint=hex(dest)))
        if kind == 4 and dest != 0x63f0a50:
            b = get(label.removeprefix(".text."))[1].data()
            check(helpers.setdefault(dest, b) == b, label)
    event, caller = get("event")
    links = [(r["r_offset"], r["r_info_type"], r["r_addend"], label.removeprefix(".text."))
             for r, label in cert.relocations(event, caller)]
    check((0x565, 4, -4, name) in links, "direct caller")
    label, = {r["symbol"].removeprefix(".text.") for r in rows if r["endpoint"] == "0x4e50b60"}
    o, h = get(label)
    nested = []
    for rec, sym in cert.relocations(o, h):
        nested.append((rec["r_offset"], rec["r_info_type"], rec["r_addend"], sym))
    helpers[0x4e50b60] = (h.data(), nested, cert.frame_records(o, label))
    return (body, name, rows, cert.frame_records(obj, name), helpers,
            caller.data(), links, cert.frame_records(event, "event"))


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(cert.sha(data) == SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {r["start"]: r for r in cert.fde_extents.eh_frame_records(data)[1]}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    text = elf.get_section_by_name(".text")
    check(text["sh_addr"] <= VA < END == idx[VA]["end"] <= text["sh_addr"]+text["sh_size"], "FDE")
    slots = {a: v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8 and a in SLOTS}
    check(slots == SLOTS, "RELATIVE")
    print("RELATIVE", [(hex(k), hex(v)) for k, v in sorted(slots.items())])
    stub = read(0x63f0a50, 6)
    check(stub[:2] == b"\xff\x25", "resume stub")
    plt = elf.get_section_by_name(".rela.plt")
    imp, = [r for r in plt.iter_relocations() if r["r_offset"] == cert.destination(stub, 0x63f0a50, 2)]
    check(imp["r_info_type"] == 7 and not imp["r_addend"] and
          elf.get_section(plt["sh_link"]).get_symbol(imp["r_info_sym"]).name == "_Unwind_Resume", "resume")
    first = extract(folder/"first")
    check(first == extract(folder/"second"), "second build")
    body, name, rows, frame, helpers, event, links, event_frame = first
    prior = json.loads((PACKETS/"RE-008-node115-event-sink/census.json").read_bytes())
    ref, = prior["records"]
    check(prior["target_sha256"] == SHA and ref["fde"] == idx[CALLER] and
          cert.sha(event) == ref["source_body_sha256"], "event")
    placed = bytearray(event)
    for (off, kind, addend, label), row in zip(links, ref["relocations"], strict=True):
        dest = int(row["endpoint"], 16)
        check((off, kind, addend) == (row["offset"], row["type"], -4), label)
        if dest != VA and not label.startswith(".rodata."):
            check(label.split("17h")[0] == row["symbol"].removeprefix(".text.").split("17h")[0], label)
        struct.pack_into("<i", placed, off, dest-CALLER-off-4)
    check(placed == read(CALLER, len(event)) and placed[0x564] == 0xe8 and
          cert.destination(placed, CALLER, 0x565) == VA, "event placement")
    print("event", len(event), len(links), hex(CALLER+0x564), placed[0x564:0x569].hex(), hex(VA))
    cert.verify_frame(CALLER, event_frame, read, idx[CALLER])
    for a, b in sorted(helpers.items()):
        if a == 0x4e50b60:
            b, nested, frames = b
            linked = bytearray(b)
            for (off, kind, addend, sym), (expected, dest, stem) in zip(nested, [
                (0x6e, 0x5b1ca90, "45drop_in_place$LT$serde_json..value..Value"),
                (0x95, 0x4e4e020, "97drop_in_place$LT$serde_json..map..Map"),
                (0xc0, 0x64df4a0, "_rjem_sdallocx"),
                (0xdd, 0x5b1ca90, "45drop_in_place$LT$serde_json..value..Value"),
                (0xff, 0x64df4a0, "_rjem_sdallocx"),
                (0x107, 0x63f0a50, "_Unwind_Resume"),
                (0x10d, 0x64df4c0, "panic_in_cleanup"),
            ], strict=True):
                check((off, kind, addend) == (expected, 9 if dest in SLOTS else 4, -4)
                      and stem in sym and b[off:off+4] == bytes(4), sym)
                struct.pack_into("<i", linked, off, dest-a-off-4)
                print(hex(a+off), sym, hex(dest))
            check(linked == read(a, idx[a]["end"]-a), "JSON drop placement")
            cert.verify_frame(a, frames, read, idx[a])
        n = idx[a]["end"]-a
        print("helper", hex(a), len(b), n, cert.sha(b), cert.sha(read(a, n)))
    target = read(VA, END-VA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(target, VA))
    check(len(ins) == 142 and sum(i.size for i in ins) == END-VA, "decode")
    edges = {i.address+i.size-VA-4 for i in ins if i.mnemonic == "call" or "rip" in i.op_str}
    check(edges == EDGES.keys(), "calls and rip-relative data")
    linked = bytearray(body)
    for i, (dest, stem) in EDGES.items():
        check(cert.destination(target, VA, i) == dest, stem)
        struct.pack_into("<i", linked, i, dest-VA-i-4)
        print(hex(VA+i), target[i:i+4].hex(), stem, hex(dest))
    stats = cert.byte_progress.compare(body, target, rows)
    print(hex(VA), len(rows), cert.sha(body), cert.sha(target), stats)
    check(linked == target and stats["relocation_qualified"], "placement")
    cert.verify_frame(VA, frame, read, idx[VA])

    def agrees(b):
        return (len(b) == len(body) and cert.byte_progress.compare(body, b, rows)["relocation_qualified"]
                and all(cert.destination(b, VA, i) == d for i, (d, _) in EDGES.items()))

    check(agrees(target) and not agrees(target[:-1]) and not agrees(target+b"\xcc"), "bounds")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not agrees(bad), i)
    for mode in ("direct", "no_flag"):
        alt = extract(folder/mode)
        check(len(alt) != len(body) or not cert.byte_progress.compare(alt, target, rows)["relocation_qualified"], mode)
        print(mode, len(alt), cert.sha(alt))
    record = dict(start=VA, end=END, fde=idx[VA], symbol=name, source_offset=0,
                  source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                  comparison=stats, relocations=rows)
    report = dict(target_sha256=SHA, records=[record])
    for filename, raw in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS clocked writer, 642 low-bit mutations")
def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    r = records[0]
    check((r["start"], r["end"]) == (VA, END), "builder")
    row = dict(id=WINDOW_PREFIX+"4e40460", component="foundation", target="node115",
               label="Clocked writer for consensus JSON events (0x4e40460)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="Rust 1.95.0 ThinLTO rolling writer",
               boundary_basis="Complete #115 .text FDE, full sink caller and full writer STT_FUNC",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    spec = importlib.util.spec_from_file_location(
        "cert", PACKETS/"RE-008-node115-listener-certificates/compare.py")
    cert = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cert)
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
