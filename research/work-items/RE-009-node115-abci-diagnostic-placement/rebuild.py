"""Issue #3923. Predict the diagnostic RELAs without reading the selected functions."""
from collections import defaultdict
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
FILTER = HERE.parent / "RE-009-node115-abci-evm-filter-identity"
sys.path.insert(0, str(FILTER))
from paired import Object, ROOT, SITES, Target, compare, operands, require, sha

# SITES supplies role assignments and FDE starts, never displacement values.
GROUPS = {k: list(SITES[k]) for k in (
    "message", "directory", "text", "integer", "list", "duration", "quoted", "quoted_text")}
GROUPS["directory"].insert(1, 0x41ca800)
GROUPS["message"].insert(1, 0x41ca900)
HELD = {a for starts in GROUPS.values() for a in starts}
MESSAGE = b"linked abci state"


def extract(out):
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler == "rustc 1.95.0 (59807616e 2026-04-14)", compiler)
    print(compiler, flush=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j6", "--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True, cwd=ROOT)
    path, = (out / "release/deps").glob("node115_abci_diagnostic_probe-*.node115_abci_diagnostic_probe.*rcgu.o")
    obj = Object(path.read_bytes())
    funcs = {}
    roles = {19: "text", 20: "directory", 421: "integer", 514: "list", 575: "duration"}
    for symbol in obj.named:
        if not symbol.startswith("_") or "..LimitedDisplay$" not in symbol:
            continue
        name, code, fields = obj.function(symbol)
        require(len(code) == 120 and len(fields) == 5, name)
        dest = fields[0][1]
        if "9ArgumentsNtB5_7Display3fmt" in dest:
            role = "message"
        else:
            require("..Quoted$" in dest, dest)
            inner = obj.function(dest)
            role = roles[len(inner[1])]
            if role in ("text", "directory"):
                funcs["quoted_text" if role == "text" else "quoted"] = inner
        obj.constant(fields[2][1], b"\xc0\0")
        obj.constant(fields[4][1], b"[...]")
        require("4core3fmt5write" in fields[3][1] and role not in funcs, role)
        funcs[role] = (name, code, fields)

    warning, = [obj.function(k) for k in obj.named if k.startswith("_") and "18write_link_warning" in k]
    _, code, refs = warning
    obj.constant(refs[0][1], MESSAGE)
    require([name for _, name in refs[2:-1]] ==
            [funcs[k][0] for k in ("message", "text", "directory", "integer")], "warning roles")
    # The first RIP-relative literal store is followed by the tagged length store.
    tag = struct.unpack_from("<I", code, refs[0][0]["offset"] + 14)[0]
    require(tag == 2 * len(MESSAGE) + 1, "literal tag")
    units, source = {}, bytearray()
    for role in GROUPS:
        symbol, code, fields = funcs[role]
        units[role] = dict(symbol=symbol, offset=len(source), size=len(code), sha256=sha(code),
                           relocations=[r for r, _ in fields], symbols=[s for _, s in fields])
        source.extend(code)
    return units, source, dict(tag=tag, template=obj.value(refs[-1][1]).hex())


def reference(folder, stem, index):
    # Only use archived object text and relocation shapes for helper searches.
    row = json.loads((folder / (stem + ".json")).read_bytes())["records"][index]
    data = (folder / ("bodies.bin" if stem == "census" else stem + ".bin")).read_bytes()
    size = row.get("source_length", row["end"] - row["start"])
    code = data[row["source_offset"]:][:size]
    require(sha(code) == row["source_body_sha256"], "reference hash")
    return code, row["relocations"]


def matches(t, code, fields):
    for start, fde in t.fdes.items():
        if start in HELD or fde["end"] - start != len(code):
            continue
        native = t.body(start)
        if compare(code, native, fields)["relocation_qualified"]:
            yield start


def unit_body(unit, source):
    code = source[unit["offset"]:][:unit["size"]]
    require(sha(code) == unit["sha256"], "unlinked hash")
    return code


def place(code, start, fields, destinations):
    linked = bytearray(code)
    for r, dest in zip(fields, destinations, strict=True):
        off = r["offset"]
        require(r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 9)
                and linked[off:off+4] == bytes(4), "invalid RELA")
        struct.pack_into("<i", linked, off, dest - start - off - 4)
    return bytes(linked)


def predict(t, units, source):
    families = defaultdict(list)
    messages = {}
    for role in ("directory", "message"):
        unit = units[role]
        for a in matches(t, unit_body(unit, source), unit["relocations"]):
            refs = operands(t.disassemble(a, t.body(a)), a, a + 120)
            inner, table, fmt, write, suffix = (refs[i][1] for i in (26, 38, 45, 61, 103))
            require(t.read(table, 24) == struct.pack("<QQQ", 0, 16, 8)
                    and t.relative[table + 24] == 0x14cd3b0, "writer table")
            require(t.read(fmt, 2) == b"\xc0\0" and t.read(suffix, 5) == b"[...]"
                    and t.relative[write] == 0x1680500, "writer constants")
            families[(table, fmt, write, suffix)].append(a)
            if role == "message":
                messages[a] = inner
    message, = set(messages.values())
    require(len(messages) == 3 and len(families) == 6 and
            sum(map(len, families.values())) == 79, "sibling inventory")
    debug, = [slot for slot, va in t.relative.items()
              if va == 0x1689750 and t.section(slot)["name"] == ".got"]
    # Find candidate callees by the complete independently built helper bodies.
    candidates = {"directory": sorted(GROUPS["quoted"] + [0x44dbc00]),
                  "text": GROUPS["quoted_text"], "integer": sorted(matches(t, *reference(FILTER, "paired", 16))),
                  "list": sorted(matches(t, *reference(
                      HERE.parent / "RE-002-node115-thinlto-wave4-census", "census", 342))),
                  "duration": []}
    for key, index in (("live", 1), ("paired", 21)):
        code, fields = reference(FILTER, key, index)
        for a in matches(t, code, fields):
            ref = operands(t.disassemble(a, t.body(a)), a, a + len(code))[fields[0]["offset"]][1]
            if t.read(ref, 8) == b"Duration":
                candidates["duration"].append(a)
    candidates["duration"].sort()
    plans = {}
    for role, starts in GROUPS.items():
        for rank, start in enumerate(starts):
            if role.startswith("quoted"):
                plans[start] = (role, [debug])
                continue
            family = min(families, key=lambda key: min(abs(start-a) for a in families[key]))
            if role == "message":
                inner = message
            elif role in ("directory", "text"):
                inner = candidates[role][rank]
            else:
                inner = min(candidates[role], key=lambda a: abs(start-a))
            plans[start] = (role, [inner, *family])
    witnesses = [dict(fields=list(key), siblings=sorted(vals),
                      methods=[t.relative[key[0]+off] for off in (24, 32, 40)])
                 for key, vals in sorted(families.items())]
    return plans, witnesses, sorted(messages), candidates


def warning_sites(t, literal):
    rows = []
    for a in (0x22ed1f0, 0x5485a60, 0x5485f80):
        body = t.body(a)
        insns = t.disassemble(a, body)
        refs = operands(insns, a, a + len(body))
        data = {ins.address: dest for ins, dest in refs.values() if ins.mnemonic == "lea"}
        addr, = [i for i, d in data.items() if t.read(d, len(MESSAGE)) == MESSAGE]
        i = next(i for i, ins in enumerate(insns) if ins.address == addr)
        tag = insns[i+2]
        require(tag.mnemonic == "mov" and tag.operands[1].imm == literal["tag"]
                and tag.operands[0].mem.disp == insns[i+1].operands[0].mem.disp + 8, "message span")
        template = bytes.fromhex(literal["template"])
        fmt, = [d for d in data.values() if t.read(d, len(template)) == template]
        methods = [d for d in data.values() if d in HELD]
        rank = 0 if a == 0x22ed1f0 else -1
        require(methods == [GROUPS[k][rank] for k in ("message", "text", "directory", "integer")],
                "formatter bindings")
        rows.append(dict(start=a, lea=addr, message=data[addr], tag_store=tag.address,
                         template=fmt, methods=methods))
    return rows


def replay(t, units, source, literal):
    plans, witnesses, messages, candidates = predict(t, units, source)
    require(len(plans) == 18, "placement count")
    rows, linked = [], bytearray()
    for start, (role, dests) in sorted(plans.items()):
        unit = units[role]
        code = unit_body(unit, source)
        fields = unit["relocations"]
        placed = place(code, start, fields, dests)
        native = t.body(start)
        before = compare(code, native, fields)
        require(before["relocation_qualified"] and placed == native, hex(start))
        rows.append(dict(start=start, fde=t.fdes[start]["fde"], role=role, offset=len(linked),
                         destinations=dests, sha256=sha(placed), differences=before["raw_difference_offsets"]))
        linked.extend(placed)
    return dict(target_sha256=sha(t.data), units=units, literal=literal, warnings=warning_sites(t, literal),
                families=witnesses, message_siblings=messages, candidates=candidates, records=rows,
                before=len(linked)-sum(len(r["differences"]) for r in rows), after=len(linked),
                remaining_masks=[]), linked


if __name__ == "__main__":
    if "--rebuild" in sys.argv:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            units, source, literal = extract(Path(tmp))
    else:
        saved = json.loads((HERE / "records.json").read_bytes())
        units, source, literal = saved["units"], (HERE / "source.bin").read_bytes(), saved["literal"]
    report, linked = replay(Target(), units, source, literal)
    for name, blob in (("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                       ("source.bin", source), ("linked.bin", linked)):
        path = HERE / name
        if sys.argv[1:] == ["--rebuild", "--write"]:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, name)
    print(HERE.name, report["target_sha256"], len(report["records"]), "FDEs",
          report["before"], "->", report["after"], "raw equal, no masks")
