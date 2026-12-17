"""RE-010 #3912. Follow the two formatter vtables of all three error converters."""
import argparse
import importlib.util
import json
import re
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.with_name("RE-015-node115-action-error-describe")
spec = importlib.util.spec_from_file_location("describe", OLD / "verify.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
from foundation_lsda_call_site import decode_lsda
from byte_progress import compare, load_registry

COPIES = (prior.FN_VA, *prior.TWINS)
SLOTS = {"drop": 0, "write_str": 24, "write_char": 32, "write_fmt": 40}
SIZES = {"describe": 586, "drop": 21, "write_str": 108, "write_char": 270,
         "write_fmt": 19, "debug": 25, "code": 14}
CHANGED = {26, 88, 203, 405, 412, 419, 444, 451, 458}
sha = prior.sha


def need(ok, why):
    if not ok:
        raise ValueError(why)


def operands(body, va):
    end = va + len(body)
    return {o["field"]: o["target"] for o in prior.operands(body, va)
            if not va <= o["target"] < end}


def image(path, node=False):
    data = path.read_bytes()
    if node:
        need(sha(data) == prior.TARGET_SHA256, "unexpected node")
    e = prior.Elf(data)
    _, fdes = prior.fde_extents.eh_frame_records(data)
    e.frames = {f["start"]: f for f in fdes}
    e.imports = {}
    for name in (".rela.dyn", ".rela.plt"):
        section = e.elf.get_section_by_name(name)
        sym = e.elf.get_section(section["sh_link"])
        for r in section.iter_relocations():
            if r["r_info_type"] in (6, 7):
                e.imports[r["r_offset"]] = sym.get_symbol(r["r_info_sym"]).name
    return e


def site_table(e, va):
    ptr = e.frames[va]["lsda"]
    raw = e.read(ptr, 44)
    decoded = decode_lsda(raw, ptr, ptr)
    need(raw[:4] == b"\xff\xff\x01\x28" and len(decoded["call_sites"]) == 7, "LSDA")
    return raw.hex()


def writer(e, addr):
    need(e.section_of(addr) == ".data.rel.ro" and
         e.read(addr + 8, 16) == struct.pack("<QQ", 24, 8), "String size/alignment")
    return {key: e.relative[addr + offset] for key, offset in SLOTS.items()}


def graph(e, fn):
    def fields(key, va):
        need(e.frames[va]["end"] == va + SIZES[key], f"{key} FDE {va:#x}")
        return operands(e.read(va, SIZES[key]), va)

    ops = fields("describe", fn)
    for a, b in [(88, 203), (107, 222), (272, 364), (405, 444), (412, 451),
                 (419, 458), (435, 474)]:
        need(ops[a] == ops[b], f"duplicated reference {a}")
    msg = e.read(ops[405], len(prior.PANIC_MSG))
    need(msg == prior.PANIC_MSG, "panic message")
    loc = ops[419]
    count, line, col = struct.unpack("<QII", e.read(loc + 8, 16))
    path = e.read(e.relative[loc], count).decode()
    need(path == "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/string.rs"
         and (line, col) == (2916, 14), "panic Location")
    debug = ops[412]
    need(e.read(debug, 24) == struct.pack("<QQQ", 0, 0, 1) and
         not any(debug+i in e.relative for i in (0, 8, 16)), "fmt::Error header")
    main = writer(e, ops[88])
    methods = {"describe": fn, **main, "debug": e.relative[debug + 24],
               "code": e.relative[ops[293]]}
    need(e.read(fields("debug", methods["debug"])[14], 5) == b"Error", "Debug text")
    table = fields("code", methods["code"])[6]
    template = e.read(ops[326], len(prior.TEMPLATE_PREFIX) + 3)
    need(template == prior.TEMPLATE_PREFIX + b"\xc0\x01)", "format template")
    stub = ops[582]
    need(e.read(stub, 2) == b"\xff\x25" and
         e.imports[stub + 6 + int.from_bytes(e.read(stub+2, 4), "little", signed=True)]
         == "_Unwind_Resume", "unwinder PLT")
    fmt = fields("write_fmt", main["write_fmt"])
    nested = writer(e, fmt[9])
    need(nested["write_fmt"] == main["write_fmt"], "recursive writer")
    dealloc = e.relative[ops[574]]
    reserve = fields("write_str", main["write_str"])[95]
    for group in (main, nested):
        need(e.relative[fields("drop", group["drop"])[16]] == dealloc, "drop allocator")
        string = fields("write_str", group["write_str"])
        need(e.imports[string[46]] == "memcpy", "String copy")
        need(string[95] == fields("write_char", group["write_char"])[113] == reserve,
             "writer reserve destinations")
    return dict(methods=methods, nested=nested, writer_table=ops[88], nested_table=fmt[9],
                debug_table=debug, reserve=reserve, dealloc=dealloc, fmt_write=e.relative[fmt[15]],
                lsda=site_table(e, fn), location=[path, line, col], message=msg.decode(),
                template=template.hex(), public_codes=e.read(table, 418*4).hex(),
                jumps=prior.jump_table(e, fn, ops[26]))


def extract(path):
    e = image(path)
    fn, size, _ = e.symbol(prior.SYM)
    need(size == 586, "linked converter size")
    layout = graph(e, fn)
    need(layout["methods"]["code"] == e.symbol(prior.CODE_SYM)[0], "public-code symbol")
    symbols = {s["st_value"]: s for s in e.elf.get_section_by_name(".symtab").iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    section = e.elf.get_section_by_name(".rela.text")
    syms = e.elf.get_section(section["sh_link"])
    relocs = list(section.iter_relocations())
    sources = {}
    for role, va in layout["methods"].items():
        n = SIZES[role]
        symbol = symbols[va]
        need(symbol["st_size"] == n, role + " symbol")
        body = e.read(va, n)
        fields = [dict(offset=r["r_offset"]-va, width=4, kind=r["r_info_type"],
                       addend=r["r_addend"], symbol=syms.get_symbol(r["r_info_sym"]).name)
                  for r in relocs if va <= r["r_offset"] < va+n]
        fields.sort(key=lambda r: r["offset"])
        need([r["offset"] for r in fields] == list(operands(body, va)), role + " linker fields")
        sources[role] = dict(symbol=symbol.name, body=body.hex(), relocations=fields)
    # Preserve the failed specialization alongside the successful comparisons.
    reserve = layout["reserve"]
    reserve_body = e.read(reserve, e.frames[reserve]["end"] - reserve)
    grow, = [t for t in operands(reserve_body, reserve).values() if e.section_of(t) == ".text"]
    grow_body = e.read(grow, e.frames[grow]["end"] - grow)
    return dict(layout=layout, sources=sources, specialized_reserve=reserve_body.hex(),
                specialized_grow=grow_body.hex())


def pair(e, va, role, source):
    body = bytes.fromhex(source["body"])
    end = va + len(body)
    need(len(body) == SIZES[role] and e.frames[va]["end"] == end, role + " extent")
    target = e.read(va, len(body))
    relocs = source["relocations"]
    offsets = [r["offset"] for r in relocs]
    refs = operands(target, va)
    need(offsets == list(refs), role + " target fields")
    result = compare(body, target, relocs)
    need(result["relocation_qualified"], role + " non-relocation difference")
    changed = bytes([body[0] ^ 1]) + body[1:]
    need(not compare(changed, target, relocs)["relocation_qualified"], "opcode control")
    placed = bytearray(body)
    for pos, dest in refs.items():
        struct.pack_into("<i", placed, pos, dest - (va + pos + 4))
    need(placed == target, "rebound body")
    for pos, dest in refs.items():
        wrong = placed.copy()
        struct.pack_into("<i", wrong, pos, dest + 1 - (va + pos + 4))
        need(wrong != target, "shifted binding")
    return dict(start=va, end=end, source_body_sha256=sha(body), target_body_sha256=sha(target),
                target_hex=target.hex(), targets=[[k, v] for k, v in refs.items()], comparison=result)


def allocation(e, addr, registry):
    # These two functions have separate Rust matches. Resolve their actual destinations
    # instead of treating a local, more specialized reserve body as equivalent.
    chain = []
    for size in (142, 233):
        row = registry[addr]
        source = row["source"]
        need(row["end"] == e.frames[addr]["end"] == addr+size and
             source["encoding"] == "binary" and not row.get("relocations"), "allocator row")
        offset = source["offset"]
        blob = (ROOT / source["path"]).read_bytes()[offset:offset+size]
        need(sha(blob) == source["body_sha256"] == row["target_body_sha256"] and
             e.read(addr, size) == blob, "linked allocator body")
        refs = operands(blob, addr)
        if size == 142:
            need(refs == {19: 0x64df498, 96: refs[96], 138: 0x64df498} and
                 e.relative[refs[19]] == 0x141e264, "allocation error helper")
        else:
            need({k: e.relative[v] for k, v in refs.items()} ==
                 {111: 0x635a790, 125: 0x635a7a0, 168: 0x63577f0, 179: 0x6355830}, "growth calls")
        chain.append(dict(start=addr, end=addr+size, window=row["id"], sha256=sha(blob)))
        if size == 142:
            addr = refs[96]
    return chain


def analyze(rust, e, registry):
    anchor = json.loads((OLD / "records.json").read_bytes())
    first = {r["field"]: int(r["node_target"], 16) for r in anchor["operands"]}
    shared = {r["field"]: int(r["got_destination"], 16) for r in anchor["operands"]
              if "got_destination" in r}
    code = HERE.with_name("RE-010-i3912-action-public-codes") / "record.json"
    layout = rust["layout"]
    need(layout["public_codes"] == json.loads(code.read_bytes())["table_hex"], "Rust codes")
    need(layout["jumps"] == json.loads((OLD / "ours.json").read_bytes())["fn"]["jump_table"],
         "Rust arm selection")
    rows = []
    for fn in COPIES:
        actual = graph(e, fn)
        for key in ("lsda", "message", "location", "template", "jumps", "public_codes"):
            need(actual[key] == layout[key], key)
        need(actual["fmt_write"] == 0x1680500 and actual["dealloc"] == 0x635de30,
             "formatter or allocator")
        ops = operands(e.read(fn, 586), fn)
        need(first.keys() == ops.keys() and {k for k in ops if first[k] != ops[k]}
             == (set() if fn == COPIES[0] else CHANGED), "copy-specific fields")
        need(all(e.relative[ops[k]] == target for k, target in shared.items()), "shared GOT")
        checks = {key: pair(e, addr, key, rust["sources"][key])
                  for key, addr in actual["methods"].items()}
        for key, addr in actual["nested"].items():
            if key != "write_fmt":
                checks["nested_" + key] = pair(e, addr, key, rust["sources"][key])
        chain = allocation(e, actual["reserve"], registry)
        rows.append(dict(layout=actual, checks=checks, allocation=chain))
    return dict(target=prior.TARGET_REL, target_sha256=prior.TARGET_SHA256, copies=rows)


def encode(record):
    return (json.dumps(record, indent=1, sort_keys=True) + "\n").encode()


def crosscheck(first, second):
    # An independent link may move functions and constants. Retain the original
    # operands in both captures and compare all non-linker bytes separately.
    def symbol(name):
        return re.sub(r"17h[0-9a-f]{16}E$|(?<=.Lanon\.)[0-9a-f]{32}", "", name)

    for key in ("lsda", "message", "location", "template", "jumps", "public_codes"):
        need(first["layout"][key] == second["layout"][key], "link data " + key)
    for key in SIZES:
        a, b = first["sources"][key], second["sources"][key]
        need(symbol(a["symbol"]) == symbol(b["symbol"]), key + " linked symbol")
        for entry in (a, b):
            va = (first if entry is a else second)["layout"]["methods"][key]
            fields = operands(bytes.fromhex(entry["body"]), va)
            need(list(fields) == [r["offset"] for r in entry["relocations"]], key + " fields")
        def signature(obj):
            return [(r["offset"], r["kind"], r["width"], symbol(r["symbol"]))
                    for r in obj["relocations"]]
        need(signature(a) == signature(b), key + " relocation identity")
        result = compare(bytes.fromhex(a["body"]), bytes.fromhex(b["body"]), a["relocations"])
        need(result["relocation_qualified"], key + " independent builds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--links", nargs=2, type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    need(not args.save or (args.links and not args.links[0].samefile(args.links[1])),
         "two Rust builds required")
    captures = ["rust.json", "second.json"]
    if args.save:
        rust, repeat = map(extract, args.links)
    else:
        rust, repeat = [json.loads((HERE / name).read_bytes()) for name in captures]
    crosscheck(rust, repeat)
    e = image(ROOT / prior.TARGET_REL, node=True)
    registry = {w["start"]: w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
    report = analyze(rust, e, registry)
    analyze(repeat, e, registry)
    if args.links and not args.save:
        need(not args.links[0].samefile(args.links[1]), "two links required")
        for link in args.links:
            fresh = extract(link)
            crosscheck(rust, fresh)
            analyze(fresh, e, registry)
    print("Two linked builds checked independently against node #115")
    body = rust["sources"]["describe"]
    for fn, row in zip(COPIES, report["copies"]):
        result = row["checks"]["describe"]["comparison"]
        print(f"{fn:#x}  raw {result['raw_equal_bytes']}/586  {len(body['relocations'])} relocations"
              f"  {result['equal_non_relocation_bytes']} equal outside relocations")
        print("  418 jumps and codes, 44 LSDA bytes, 5 methods and 3 nested copies agree")
        print("  linked allocation helpers", *(hex(h["start"]) for h in row["allocation"]))
    files = {"rust.json": encode(rust), "second.json": encode(repeat),
             "comparison.json": encode(report),
             "rebuilt.hex": (body["body"] + "\n").encode()}
    for name, data in files.items():
        if args.save:
            (HERE / name).write_bytes(data)
        else:
            need((HERE / name).read_bytes() == data, name + " drift")


if __name__ == "__main__":
    main()
