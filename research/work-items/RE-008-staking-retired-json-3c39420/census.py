"""RE-008 #3928. RetiredSigner pretty JSON specialization for node #115."""
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-008-staking-row208-3bcbc80/census.py")
fields, cfi, Node, check, sha, NODE, eh_frame_records, place = (
    base[k] for k in "fields cfi Node check sha NODE eh_frame_records place".split())
ROOT, END, PARENT, SITE = 0x3c39420, 0x3c39722, 0x460bd20, 0x460c10d
KEY, ADDRESS, NUMBER, RESERVE = 0x4713ba0, 0x3ee7590, 0x4504e20, 0x43bd910
COPY, FAIL, ADD, SUB, ERROR = 0x64df508, 0x64df730, 0x64df520, 0x64df848, 0x64df498
SLOTS = {FAIL: 0x1680e60, ADD: 0x1681da0, SUB: 0x1681e40, ERROR: 0x141e264}
PLAN = {
    ROOT: [0x7bbe92, KEY, ADDRESS, 0x454310, KEY, NUMBER, COPY, RESERVE,
           0x7db8e6, 0x6493ad0, FAIL, *([RESERVE]*5), 0x64787e0, ADD, 0x64787c8, SUB],
    NUMBER: [0x7d3cd3]*3 + [COPY, RESERVE, 0x648f320, SUB, 0x648f320, ADD],
    RESERVE: [ERROR, 0x43bd550, ERROR],
}
SYMBOLS = {KEY: "serialize_key", ADDRESS: "7address", NUMBER: "7decimal",
           RESERVE: "do_reserve_and_handle", COPY: "memcpy", FAIL: "5panic",
           ADD: "panic_const_add_overflow", SUB: "panic_const_sub_overflow",
           ERROR: "handle_error", 0x43bd550: "finish_grow"}
LITERALS = {0x7bbe92: b"validator", 0x454310: b"last_epoch_round",
            0x7db8e6: b"internal error: entered unreachable code",
            0x7d3cd3: "".join(f"{i:02d}" for i in range(100)).encode()}
LOCATIONS = {0x6493ad0: (664, 42), 0x64787e0: (2022, 9), 0x64787c8: (2032, 9),
             0x648f320: (224, 1)}
WINDOW_PREFIX = "node115-staking-retired-json-3c39420"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["start"] == ROOT and r["end"] == END and r["source_body_sha256"] == bodies_sha
          and r["placed_sha256"] == r["target_sha256"], "window")
    path = "research/work-items/" + HERE.name
    doc, body = path + "/census.json", path + "/bodies.bin"
    row = dict(id=WINDOW_PREFIX, component="staking", target="node115",
               label="RetiredSigner pretty JSON record with validator and last_epoch_round (0x3c39420)",
               start=ROOT, end=END, target_body_sha256=r["target_sha256"], evidence=doc,
               source_kind="Rust 1.95.0 ThinLTO with serde_json 1.0.154 borrowed Vec specialization",
               source=dict(path=body, offset=0, encoding="binary", length=END-ROOT, body_sha256=bodies_sha),
               boundary_basis="FDE, STT_FUNC, CFI and pretty sequence caller 0x460bd20",
               relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={doc:census_sha, body:bodies_sha})


def read(root):
    fs = {}
    for path in sorted(root.glob("retired.retired.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name(".symtab")
        for sym in tab.iter_symbols():
            if sym["st_info"].type == "STT_FUNC" and sym["st_size"]:
                fs.setdefault(sym.name, []).append((obj, tab, sym, obj.get_section(sym["st_shndx"])))
    return fs


def payload(fs, fn, name):
    if name.startswith("."):
        sec = fn[0].get_section_by_name(name)
        if sec:
            return sec.data()
    for group in fs.values():
        for obj, tab, _, _ in group:
            for sym in tab.get_symbol_by_name(name) or []:
                if sym["st_shndx"] != "SHN_UNDEF":
                    return obj.get_section(sym["st_shndx"]).data()[
                        sym["st_value"]:sym["st_value"]+sym["st_size"]]
    raise ValueError(name)


def compare(node, frames, fs, start, fn):
    raw = fn[3].data()
    check(fn[2]["st_value"] == 0 and fn[2]["st_size"] == len(raw), "STT_FUNC")
    frame = frames[start]
    size = frame["end"]-start
    target = node.read(start, size)
    plan, rows = PLAN[start], fields(fn)
    for r, dst in zip(rows, plan, strict=True):
        p = r["offset"]
        r["destination"] = hex(dst)
        if dst in SYMBOLS:
            got = dst in SLOTS or dst == COPY
            check(SYMBOLS[dst] in r["symbol"] and r["kind"] == (9 if got else 4), "edge")
            if not got:
                check(raw[p-1] == 0xe8 and dst in frames, "call")
            continue
        check(r["kind"] == 2, "PC32")
        buf = payload(fs, fn, r["symbol"])
        if dst in LITERALS:
            check(buf == LITERALS[dst] == node.read(dst, len(buf)), "literal")
        else:
            linked = node.read(dst, 24)
            _, n, line, col = struct.unpack("<QQII", linked)
            file = node.read(node.relative(dst), n)
            check((line, col) == LOCATIONS[dst] and file.endswith(
                b"/itoa/src/lib.rs" if dst == 0x648f320 else b"/serde_json/src/ser.rs"), "Location")
            r.update(target_location=linked.hex(), target_path=file.decode())
        r["source_data"] = buf.hex()
    linked = place(raw, start, size, rows, plan)
    check(linked == target and node.read(start+1, size) != target, "placement")
    for i in range(len(plan)):
        bad = plan.copy()
        bad[i] += 1
        check(place(raw, start, size, rows, bad) != target, "shifted destination")
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            changed = place(bad, start, size, rows, plan)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in rows),
                  "mutation rejection")
        else:
            check(changed != target, "mutation")
    try:
        place(raw[:-1], start, size, rows, plan)
    except ValueError as exc:
        check(str(exc) == "extent", "truncation")
    else:
        raise ValueError("accepted short body")
    return dict(**frame, source_offset=0, symbol=fn[2].name, raw=raw.hex(), placed=linked.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(linked),
                raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)),
                relocations=rows, unwind=cfi(node, frame, fn))


def main():
    node = Node()
    check(sha(node.data) == NODE, "node #115")
    frames = {f["start"]: f for f in eh_frame_records(node.data)[1]}
    check(frames[ROOT]["end"] == END and frames[PARENT]["end"] == 0x460c47e, "FDEs")
    caller = node.read(SITE-13, 21)
    check(caller == bytes.fromhex("488b7c24604c8b6424084c89e6e8") +
          struct.pack("<i", ROOT-SITE-5) + bytes.fromhex("4885c0"), "row call")
    for pos, dst in SLOTS.items():
        check(node.relative(pos) == dst, "GOT")
    elf = ELFFile(io.BytesIO(node.data))
    text = elf.get_section_by_name(".text")
    data, base_va = text.data(), text["sh_addr"]
    sites = []
    for opcode in (b"\xe8", b"\xe9"):
        offset = data.find(opcode)
        while 0 <= offset <= len(data)-5:
            pos = base_va + offset
            if pos+5+struct.unpack_from("<i", data, offset+1)[0] == ROOT:
                sites.append(pos)
            offset = data.find(opcode, offset+1)
    check(sites == [SITE], "direct references")
    copy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == COPY]
    check(copy["r_info_type"] == 6 and
          elf.get_section_by_name(".dynsym").get_symbol(copy["r_info_sym"]).name == "memcpy", "copy")
    build = Path(sys.argv[1])
    fs = read(build/"vec")
    fn, = fs["write_retired"]
    root = compare(node, frames, fs, ROOT, fn)
    helpers, gaps = {}, {}
    for dest in [KEY, ADDRESS, NUMBER, RESERVE]:
        r = root["relocations"][PLAN[ROOT].index(dest)]
        child, = fs[r["symbol"]]
        if dest in PLAN:
            helpers[hex(dest)] = compare(node, frames, fs, dest, child)
        else:
            gaps[hex(dest)] = dict(symbol=r["symbol"], raw=child[3].data().hex(),
                                   target=node.read(dest, frames[dest]["end"]-dest).hex(),
                                   fields=fields(child))
    raw = fn[3].data()
    mask = {i for r in fields(fn) for i in range(r["offset"], r["offset"]+4)}
    peers = [a for a, f in frames.items() if f["end"]-a == len(raw)]
    hits = [a for a in peers if all(i in mask or x == y for i, (x, y) in enumerate(
        zip(raw, node.read(a, len(raw)), strict=True)))]
    check(hits == [ROOT], "uniqueness")
    alt, = read(build/"fallible")["write_retired"]
    other = alt[3].data()
    excluded = {i for r in fields(alt) for i in range(r["offset"], r["offset"]+4)}
    diff = [i for i, (x,y) in enumerate(zip(other, node.read(ROOT, END-ROOT), strict=True))
            if i not in excluded and x != y]
    check(len(diff) == 105 and diff[0] == 308, "fallible control")
    doc = dict(target_sha256=NODE, records=[root], caller=frames[PARENT], call_site=hex(SITE),
               call_block=caller.hex(), helpers=helpers, gaps=gaps, same_size=len(peers), hits=hits,
               slots={hex(k):hex(v) for k,v in SLOTS.items()}, copy_slot=hex(COPY),
               fallible=dict(raw=other.hex(), relocations=fields(alt), non_field_diff=diff))
    for path, data in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--write"]:
            (HERE/path).write_bytes(data)
        check((HERE/path).read_bytes() == data, path)
    print("Linux #115", NODE)
    for r in [root, *helpers.values()]:
        print(hex(r["start"]), "raw", r["raw_equal"], "placed", r["end"]-r["start"],
              "fields", len(r["relocations"]), "CFI extra nops", r["unwind"]["extra_nops"])
    print("Root masked hits", len(hits), "of", len(peers), "equal extents")
    print("Fallible writer", len(other), "non-field differences", len(diff))
    for addr, g in gaps.items():
        print(addr, "helper gap", len(g["raw"])//2, "vs", len(g["target"])//2)


if __name__ == "__main__":
    main()
