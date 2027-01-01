"""RE-012 #3921. Request field writers from the owned request model."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
old = runpy.run_path(str(ITEMS / "RE-012-info-perp-collect-115/census.py"))
base, q, relocs, require, sha = (old[k] for k in ("base", "q", "relocs", "require", "sha"))
ERROR, ALLOC, COPY, FREE, RESUME = (base[k] for k in ("ERROR", "ALLOC", "COPY", "FREE", "RESUME"))
TEXT, ADDRESS, BOOL = 0x26EB830, 0x26EBE80, 0x26EC100
PREFIX = [ERROR, ALLOC, COPY, FREE]
INSERT = [("11insert_full", 4, 0x2B6CB40), ("drop_in_place$LT$serde_json..value..Value", 4, 0x26AE950)]
TOKEN = [(".LCPI", 2, 0x455FD0), (".LCPI", 2, 0x4536B0), ("error5Error6syntax", 9, 0x64E0B08)]
HEX = ("impl_serde9serialize10to_hex_raw", 9, 0x64E4D08)
CLONE = [ERROR, ALLOC, COPY]
CLEAN = [ERROR, FREE, RESUME]
PLAN = {
    TEXT: (559, "text", 13, PREFIX + CLONE + INSERT + TOKEN + CLEAN),
    ADDRESS: (631, "optional address", 2, PREFIX + [HEX] + CLONE + TOKEN + INSERT + CLEAN),
    BOOL: (429, "Boolean", 8, PREFIX + INSERT + TOKEN + [ERROR]),
}
WINDOW_PREFIX = "node115-info-request-fields-"


def objects(path):
    functions = {}
    for f in sorted(path.glob("request.request*.o")):
        obj = ELFFile(io.BytesIO(f.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            if "serialize_field17" not in sym.name and "Request$GT$9serialize" not in sym.name:
                continue
            sec = obj.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size and
                    sym.name not in functions, "ambiguous source extent")
            functions[sym.name] = obj, sec
    return functions


def incoming(node, funcs):
    """Derive the concrete symbols from calls in the two rebuilt serializers."""
    symbols, callers = {}, {}
    for va, name, size, count in [(0x273BF30, "..InfoRequest", 11408, 386),
                                  (0x273F3B0, "..FileSnapshotRequest", 682, 22)]:
        (obj, sec), = [v for k, v in funcs.items() if name+"$GT$9serialize" in k and v[1].data_size == size]
        fields = list(relocs(obj, sec.name))
        mask = {o+j for o, *_ in fields for j in range(4)}
        require(len(fields) == count and len(mask) == count*4 and all(
            i in mask or a == b for i, (a, b) in enumerate(zip(sec.data(), node.code(va), strict=True))
        ), "caller changed")
        ops = node.instructions(va)
        sites = {i.address: i.operands[0].imm for i in ops
                 if i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm in PLAN}
        for off, kind, sym, add, _ in fields:
            pc = va + off - 1
            if pc not in sites:
                continue
            dest = sites.pop(pc)
            require(kind == 4 and add == -4 and "15serialize_field17" in sym and
                    sec.data()[off-1:off+4] == b"\xe8"+bytes(4) and
                    symbols.setdefault(dest, sym) == sym, "writer symbol")
            pos, = [j for j, op in enumerate(ops) if op.address == pc]
            prior = ops[pos-5:pos]
            lea, = [op for op in prior if op.mnemonic == "lea" and op.op_str.startswith("rsi, [rip")]
            size_arg, = [op for op in prior if op.mnemonic == "mov" and op.op_str.startswith("edx, ")]
            length = size_arg.operands[1].imm
            address = lea.address + lea.size + lea.disp
            key = node.read(address, length, ".rodata")
            _, k, _, bias, symbol = next(f for f in fields if f[0] == lea.address-va+lea.disp_offset)
            start = symbol["st_value"] + bias + 4
            literal = obj.get_section(symbol["st_shndx"]).data()
            require(k == 2 and start >= 0 and literal[start:start+length] == key, "field name")
            callers.setdefault(dest, []).append(dict(pc=hex(pc), key=key.decode("ascii"),
                                                      data=hex(address), length=length))
        require(not sites, "unresolved writer call")
    require(len(set(symbols.values())) == 3 and all(len(callers[a]) == v[2] for a, v in PLAN.items()),
            "writer counts")
    return symbols, callers


def constants(node, obj, sec):
    parts = []
    for _, kind, _, add, sym in relocs(obj, sec.name):
        if kind == 2:
            pos = sym["st_value"]
            data = obj.get_section(sym["st_shndx"]).data()[pos:pos+16]
            dest = TOKEN[len(parts)][2]
            require(add == -4 and data == node.read(dest, 16, ".rodata"), "raw token")
            parts.append(data)
    tail, head = parts
    token = b"$serde_json::private::RawValue"
    require(head == token[:16] and tail == token[14:], "overlapping token halves")
    for i in range(len(token)):
        changed = bytearray(token)
        changed[i] ^= 1
        require((changed[:16], changed[14:]) != (head, tail), "token mutation")
    return [part.hex() for part in parts]


def plain_frame(node, obj, sec, va):
    f = node.frame(va)
    data = obj.get_section_by_name(".eh_frame").data()
    pc, = [o for o, k, n, a, _ in relocs(obj, ".eh_frame") if (k, n, a) == (2, sec.name, 0)]
    start = pc - 8
    cie = pc - 4 - struct.unpack_from("<I", data, pc - 4)[0]
    def record(pos):
        return data[pos:pos+4+struct.unpack_from("<I", data, pos)[0]]
    src = record(start)
    dest = f["fde"]
    placed = bytearray(src)
    require(f["lsda"] is None and src[8:12] == bytes(4), "plain FDE")
    struct.pack_into("<Ii", placed, 4, dest+4-f["cie"], va-dest-8)
    require(placed == node.read(dest, len(placed), ".eh_frame") and
            record(cie) == node.read(f["cie"], len(record(cie)), ".eh_frame"), "plain FDE or CIE")
    return dict(source_fde=src.hex(), linked_fde=placed.hex(), cie=record(cie).hex())


def census(build):
    node = q["Image"](q["NODE"])
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn").data()
    slots = {0x64E4D08: 0x2EABB50, 0x64E0B08: 0x5C54800, 0x64EFA28: 0x5CAD7B0}
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "GOT")
    main, split, short = (objects(build / mode) for mode in ("fields", "split", "short"))
    symbols, sites = incoming(node, main)
    records, bodies = [], b""
    for va, (size, label, count, plan) in PLAN.items():
        name = symbols[va]
        obj, sec = main[name]
        raw = sec.data()
        r = base["compare"](node, obj, sec, va, (size, name, plan))
        r["constants"] = constants(node, obj, sec)
        r["exceptions"] = (plain_frame if va == BOOL else old["dex"]["exact_frame"])(node, obj, sec, va)
        fields = r.pop("fields")
        mask = {f["offset"] + j for f in fields for j in range(4)}
        operands = {}
        for i in node.instructions(va):
            if "rip" in i.op_str:
                operands[i.address-va+i.disp_offset] = i.address+i.size+i.disp
            elif i.mnemonic == "call" and i.imm_size == 4:
                operands[i.address-va+i.imm_offset] = i.operands[0].imm
        require(operands == {f["offset"]: int(f["dest"], 16) for f in fields}
                and len(mask) == 4*len(fields), "operand coverage")
        spans = sorted(a for a, fs in node.frames.items() if len(fs) == 1 and fs[0]["end"]-a == size)
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                           enumerate(zip(raw, node.code(a), strict=True)))]
        require(va in matches, "missing candidate")
        for i in set(range(size))-mask:
            bad = bytearray(raw)
            bad[i] ^= 1
            require(base["place"](va, bad, fields) != node.code(va), "instruction mutation")
        ctrl = split[name][1].data()
        require(len(ctrl) == {TEXT: 548, ADDRESS: 617, BOOL: 416}[va], "CGU control")
        narrow = short[name][1].data()
        changes = [(i, a, b) for i, (a, b) in enumerate(zip(raw, narrow, strict=True)) if a != b]
        require(changes == ([(230, 20, 19)] if va == ADDRESS else []), "address width")
        r.update(start=va, end=va+size, source_offset=len(bodies), source_body_sha256=r.pop("raw_sha256"),
                 relocations=fields, callers=sites[va], candidates=spans, matches=matches,
                 split=ctrl.hex(), short_changes=changes, short_sha256=sha(narrow))
        records.append(r)
        bodies += raw
        print(label, count, "calls,", len(matches), "matches among", len(spans), "FDEs,",
              size-len(mask), "mutations rejected, split", len(ctrl), "short", changes)
    h = ITEMS/"RE-015-node115-info-api-identity-batch-10/harness"
    v = ITEMS/"RE-008-node115-serde-json-newtype-variant/harness/vendor/impl-serde-0.4.0"
    inputs = [HERE/"build.sh", HERE/"address.rs", ITEMS/"RE-001-node115-info-request-owned/request.rs",
              ITEMS/"RE-001-node115-l1map-sampler/jem.rs", h/"Cargo.toml", h/"Cargo.lock",
              v/"src/lib.rs", v/"src/serialize.rs"]
    inputs += [Path(m["__file__"]).resolve() for m in (old, base, base["timing"], old["dex"], q)]
    result = dict(target_sha256=q["SHA"], records=records, slots=slots, bindings=base["bindings"](node),
                  sources={str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in inputs})
    return (json.dumps(result, indent=2, sort_keys=True)+"\n").encode(), bodies


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    source, evidence = path+"/bodies.bin", path+"/census.json"
    windows = []
    for i, (va, r) in enumerate(zip(PLAN, records, strict=True)):
        require(r["start"] == va and r["matches"] == [va], "registration")
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="info-api", dependency="vendored-crates",
            target="node115", start=va, end=r["end"], evidence=evidence,
            label="serde_json SerializeStruct::serialize_field for InfoRequest "+PLAN[va][1],
            source_kind="serde_json 1.0.151 instantiated by the independent InfoRequest model",
            boundary_basis="Whole #115 FDE, caller RELAs, complete ThinLTO STT_FUNC, CIE, CFI and LSDA where present",
            target_body_sha256=r["target_sha256"],
            source=dict(path=source, encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def register(delta):
    sys.path.insert(0, str(ROOT/"tools"))
    from vaults_registry_i3925 import load, upsert_windows
    shard = "research/byte-windows/fp-info-api.json"
    rows = delta["windows"]
    registry = load()
    local = json.loads((ROOT/shard).read_bytes())["windows"]
    for row in rows:
        hits = [w for w in registry["windows"] if w["target"] == "node115" and
                (w["id"] == row["id"] or (w["start"] < row["end"] and row["start"] < w["end"]))]
        require(not hits or (hits == [row] and row in local), "registry collision")
    before = (ROOT/shard).read_text()
    upsert_windows(rows, shard=shard, evidence=delta["evidence_sha256"])
    if before.startswith("{\n"):
        data = json.loads((ROOT/shard).read_bytes())
        (ROOT/shard).write_text(json.dumps(data, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    delta = build_delta(json.loads(report)["records"], sha(bodies), sha(report))
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "drift "+name)
        print(name, sha(data))
    if args.register:
        register(delta)
