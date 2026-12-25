"""Compiler-only projection. No captured image or prior resolved address is needed."""
import json
from pathlib import Path

from capture import check, field, files, raw, select, sha, shape

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
MAPS = ITEMS / "RE-009-i3910-maps36"
DECODE = ITEMS / "RE-009-i3910-decode-full"
ARCH = ITEMS / "RE-009-i3910-archive-decoders"
TWAP = ITEMS / "RE-005-i3912-twap-custom"
SIB = ITEMS / "RE-002-node115-thinlto-wave4-census"
DISPLAY = ITEMS / "RE-010-i3912-error-display-match"
# Producer order here follows the frozen work request.
START = {"ring": 0x24f9cd0, "result": 0x187f1b0, "iter": 0x282a5e0,
         "custom": 0x18bdbb0, "receipts": 0x2327c00}
LENGTH = dict(zip(START, (126, 66, 172, 218, 116), strict=True))


def load(path):
    return json.loads(path.read_bytes())


def project(pos, neg):
    units = files(pos, "iter.iter.*rcgu.o")
    def pick(token, size, suffix=""):
        candidates = [f for f in units if any(suffix in n for n in f[2])]
        return select(candidates, token, size)

    funcs = dict(result=pick("6Result", 66), ring=pick("VecDeque", 126, "UniqueMap"),
                 receipts=pick("11ReceiptWire", 116), iter=pick("8IntoIter", 172),
                 pair_iter=pick("8IntoIter", 204), error=pick("3rmp5Error", 56),
                 item=pick("4Item", 239))
    # Both iterator sizes call the very same CGU-private Content drop, including cleanup.
    content = field(funcs["iter"], 46)
    funcs["content"] = pick(content, 445)
    check(content == field(funcs["iter"], 125) and all(
          content == field(funcs["pair_iter"], off) for off in (48, 61, 118)), "Content sharing")
    check(field(funcs["result"], 40) == field(funcs["error"], 30), "shared I/O symbol")
    check(all(field(funcs["receipts"], i) in funcs["item"]["symbols"] for i in (46, 93)), "Item drop")
    table = {}
    for key, offset in (("result", 22), ("error", 12)):
        f = funcs[key]
        [o] = [o for o, unit, _, idx, _, _ in units if unit == f["unit"] and idx == f["section"]]
        kind, ref, add = o.relocations(f["section"])[offset]
        idx = o.syms[ref][2]
        check((kind, add) == (2, -4) and o.section_name(idx) == field(f, offset)
              and o.section(idx) == bytes(28), "seven-way table")
        rows = []
        for i, (kind, ref, add) in sorted(o.relocations(idx).items()):
            check(kind == 2 and o.syms[ref][2] == f["section"] and o.syms[ref][3] == 0,
                  "jump table references containing text")
            rows.append([i, kind, add])
        check([x[0] for x in rows] == list(range(0, 28, 4)), "all cases")
        table[key] = rows
    trial = files(neg, "iter.iter.*rcgu.o")
    controls = dict(address=select(trial, "6Result", 66), bytes=select(trial, "VecDeque", 451),
                    other=pick("7Content", 116),
                    partial_slice=pick(field(funcs["ring"], 78), 308),
                    partial_io=pick(field(funcs["result"], 40), 170),
                    partial_row=pick(field(funcs["result"], 5), 369))
    return dict(functions=funcs, tables=table, controls=controls)


def shaped(entry):
    return dict(size=entry["size"], sha256=entry["sha256"], offsets=entry["fields"])


def supplement(probe):
    funcs = probe["functions"]
    template = {}
    parts = {r["start"]: r for r in load(DECODE / "records.json")}
    def operators(start):
        r = parts[start]
        return {v["offset"]: v["compiled"] for v in r["fields"]}
    def source(start):
        r = parts[start]
        return dict(sha256=r["sha256"], size=r["bytes"], offsets=sorted(operators(start)),
                    symbol=r["symbol"])
    for name, key in (("reader", "0x1968f20"), ("visitor", "0x183e710"),
                      ("row", "0x18a49a0"), ("map", "0x1896930")):
        template[name] = source(key)
    reader, visitor = operators("0x1968f20"), operators("0x183e710")
    row = operators("0x18a49a0")
    for i, name, token in ((9691, "ring", "ReadPrecompileResult"), (9778, "receipts", "ReceiptWire"),
                           (11364, "result", "EvmArchiveBlock"), (4509, "error", "rmp_serde")):
        check(shaped(reader[i]) == shape(funcs[name]) and token in reader[i]["function"], name)
    check(shaped(visitor[1598]) == shape(funcs["item"]) == shaped(row[78]), "receipt type")
    check(shaped(row[366]) == shaped(operators("0x1896930")[186]), "shared 56-byte pair release")
    template.update(slice=shaped(row[366]), args=shaped(reader[1084]))
    arch = load(ARCH / "objects.json")
    misc = arch["misc"]["sections"][arch["misc"]["symbol"]]
    template["snapshot"] = dict(size=4576, sha256=misc["sha256"],
                                offsets=[v[0] for v in misc["refs"]], symbol=arch["misc"]["symbol"])
    matches = {}
    for name, parent, off in (("ring", "bin", 0x5d0), ("ring", "evm", 0x25db),
                              ("iter", "misc", 0x98e), ("pair_iter", "misc", 0x8e4),
                              ("result", "evm", 0x2c64), ("error", "evm", 0x119d)):
        root = arch[parent]
        entries = root["sections"]
        [symbol] = [v[3] for v in entries[root["symbol"]]["refs"] if v[0] == off]
        origin = entries[symbol]
        check(origin["raw"] == funcs[name]["raw"] and origin["refs"] == [v[:3] for v in funcs[name]["fields"]],
              "cross-build " + name)
        matches[parent + "_" + name] = symbol
    return template, matches


def corpus(probe):
    """Read only ET_REL facts from the earlier comparisons. No resolved callee from a root."""
    template, matches = supplement(probe)
    obj = {r["start"]: r for r in load(DECODE / "records.json")}
    child = obj["0x18bdbb0"]
    args = {v["offset"]: v["compiled"] for v in child["fields"]}
    check(args[116] == args[200] and "admission5Error" in args[116]["function"], "custom error")
    # Two independent Rust objects with the same local bytes and RELA positions.
    [src] = [x for x in load(TWAP / "comparison.json")["sources"] if "rmp_serde" in x["symbol"]]
    b = (TWAP / "bodies.bin").read_bytes()[src["source_offset"]:src["source_offset"]+child["bytes"]]
    check(sha(b) == child["sha256"] == src["source_body_sha256"], "custom compiler bodies")
    rela = [[x["offset"], x["kind"], x["addend"]] for x in src["relocations"]]
    check(rela == [[x["offset"], x["kind"], x["delta"]-4] for x in child["fields"]],
          "custom RELA signatures")
    fields = []
    for off, kind, add in rela:
        shape_info = args[off]
        sym = shape_info.get("function") or shape_info.get("undefined") or "data."+str(off)
        fields.append([off, kind, add, sym])
    custom = dict(fields=fields, raw=b.hex(), symbols=[child["symbol"]],
                  unwind=load(DECODE / "children.json")["0x18bdbb0"]["object_frame"])
    template.update(action=shaped(args[116]), unwrap=shaped(args[164]),
                    panic=shaped(args[214]), short_fmt=shaped(args[81]))
    # Display in decode-full was intentionally limited to the hash mismatch variant.
    # Independent 418-tag Display shape, not the short formatter in that harness.
    display = load(DISPLAY / "records.json")
    b = bytes.fromhex((DISPLAY / "rebuilt.hex").read_text())
    check(sha(b) == display["source_body_sha256"] and len(b) == 14879, "full Display")
    template["display"] = dict(size=len(b), sha256=sha(b), offsets=[r["offset"] for r in display["relocations"]])
    others = load(SIB / "census.json")["records"]
    body = (SIB / "bodies.bin").read_bytes()
    for i, n in enumerate((196, 349, 309, 213), 237):
        x = others[i]
        check("rmp_serde" in x["symbol"] and "custom" in x["symbol"] and
              sha(body[x["source_offset"]:x["source_offset"]+n]) == x["source_body_sha256"],
              "MessagePack sibling template")
        template["custom" + str(n)] = dict(size=n, sha256=x["source_body_sha256"],
                                           offsets=[r["offset"] for r in x["relocations"]])
    for name, x in load(MAPS / "compiler.json")["native"].items():
        if name in ("_rjem_sdallocx", "panic_in_cleanup"):
            p = x["source"]
            b = Path(p["path"]).read_bytes()[p["offset"]:p["offset"]+p["length"]]
            check(sha(b) == p["body_sha256"] == x["sha256"] and len(b) == x["size"], "native source")
            template[name] = dict(size=len(b), sha256=sha(b), offsets=[])
    io = ITEMS / "RE-001-node115-wave20-unattributed-a-census"
    io_source = load(io / "windows.json")["records"][743]
    i, n = io_source["source_offset"], io_source["bytes"]
    b = (io / "bodies.bin").read_bytes()[i:i+n]
    check(n == 206 and "std..io..error..Error" in io_source["source_symbol"]
          and sha(b) == io_source["source_body_sha256"], "full std::io::Error")
    template["io"] = dict(size=n, sha256=sha(b), offsets=[x["offset"] for x in io_source["relocations"]])
    for name in ("content", "pair_iter", "item", "error"):
        template[name] = probe["functions"][name]
    return dict(templates=template, functions=dict(probe["functions"], custom=custom),
                tables=probe["tables"], data={k: args[k] for k in (62, 134, 141, 148)},
                matches=matches)
