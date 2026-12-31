"""RE-012 #3921. Three direct-buffer Boolean fields under a single L4 order writer."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-012-info-l4-timestamp-115"
t = runpy.run_path(str(PREV/"census.py"))
q, sha, base, relocs, require, register = (t[k] for k in ("q", "sha", "base", "relocs", "require", "register"))
VA, TEXT, MARKER = 0x260FB40, 0x25E8BF0, 0x25EAB50
PLAN = [("3str9write_str", 4, TEXT), ("Marker5to_u8", 4, MARKER), t["GROW"]]
SITES = [(0x248, 0x25de1eb, 145, "isTrigger"), (0x2b4, 0x25de257, 146, "isPositionTpsl"),
         (0x2dd, 0x25de280, 147, "reduceOnly")]
WINDOW_PREFIX = "node115-info-l4-flags-"


def functions(folder, count):
    paths = sorted(folder.glob("*.o"))
    require(len(paths) == count, "codegen units")
    result = {}
    for path in paths:
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = obj.get_section(sym["st_shndx"])
            if sym["st_value"] == 0 and sym["st_size"] == sec.data_size:
                result.setdefault(sym.name, []).append((obj, sec))
    return result


def incoming(node, funcs):
    (obj, sec), = [pair for name, pairs in funcs.items() if "order..Order$u20$as" in name
                   for pair in pairs if pair[1].data_size == 1293]
    refs = {o: (k, name, bias, sym) for o, k, name, bias, sym in relocs(obj, sec.name)}
    native = node.code(t["CALLER"])
    sites = [op.address for op in node.instructions(t["CALLER"]) if op.mnemonic == "call" and op.op_str == hex(VA)]
    require(sites == [s[1] for s in SITES] and len(native) == 1401, "caller")
    records, names = [], set()
    for offset, pc, field, key in SITES:
        code = sec.data()[offset-26:offset+5]
        start = pc-t["CALLER"]-26
        target = native[start:start+31]
        k, name, bias, sym = refs[offset-15]
        require((k, bias) == (2, -4) and sym["st_value"] == 0, "literal relocation")
        literal = obj.get_section(sym["st_shndx"]).data()
        address = pc-11+struct.unpack_from("<i", target, 11)[0]
        require(literal == key.encode() == node.read(address, len(key), ".rodata"), "field key")
        k, name, bias, _ = refs[offset+1]
        require((k, bias) == (4, -4) and "SerializeStruct$GT$15serialize_field" in name, "writer relocation")
        names.add(name.removeprefix(".text."))
        require(code[11:15] == code[27:] == bytes(4) and code[4] == field and code[19] == len(key), "arguments")
        linked = bytearray(code)
        struct.pack_into("<i", linked, 11, address-(pc-11))
        struct.pack_into("<i", linked, 27, VA-pc-5)
        require(linked == target, "call site")
        records.append(dict(pc=hex(pc), key=key, offset=field, literal=hex(address), source=code.hex(),
                            target=target.hex(), source_call=offset))
    name, = names
    pair, = funcs[name]
    return pair, dict(calls=records, source_size=sec.data_size, target_size=len(native),
                      source_hash=sha(sec.data()), target_hash=sha(native))


def census(build):
    node = q["Image"](q["NODE"])
    flags, normal = functions(build/"flags", 3), functions(build/"normal", 5)
    (obj, sec), caller = incoming(node, flags)
    raw = sec.data()
    r = base["compare"](node, obj, sec, VA, (130, sec.name, PLAN))
    r["exceptions"] = t["prev"]["plain_frame"](node, obj, sec, VA)
    fields = r.pop("fields")
    mask = {f["offset"]+j for f in fields for j in range(4)}
    require([f["offset"] for f in fields] == [32, 54, 120], "calls")
    spans = sorted(a for a, fs in node.frames.items() if len(fs) == 1 and fs[0]["end"]-a == len(raw))
    hits = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                     enumerate(zip(raw, node.code(a), strict=True)))]
    require(hits == [VA], "twins")
    for i in set(range(130))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(base["place"](VA, bad, fields) != node.code(VA), "mutation")
    helpers = []
    error = ("12handle_error", 9, 0x64DF498)
    for f, size, plan in zip(fields, [650, 78, 142],
                            [[("memcpy", 9, 0x64DF508)]+[t["GROW"]]*8, [],
                             [error, ("11finish_grow", 4, 0x231DC90), error]], strict=True):
        va = int(f["dest"], 16)
        (o, s), = flags[f["symbol"]]
        if va == TEXT:
            require(s.data_size == 463, "string control")
            r["short_string"] = s.data().hex()
            (o, s), = [pair for name, pairs in normal.items() if "3rmp6encode3str9write_str" in name
                       for pair in pairs if pair[1].data_size == size]
        if va == MARKER:
            require(o.get_section_by_name(".rela"+s.name) is None and s.data_size == size
                    and s.data() == node.code(va), "raw marker")
            helper = dict(start=hex(va), raw=s.data().hex(), raw_equal=size, fde=node.frame(va))
            print("Marker 78/78 raw")
        else:
            helper = base["compare"](node, o, s, va, (size, s.name, plan))
        helper["exceptions"] = t["prev"]["plain_frame"](node, o, s, va)
        helper["units"] = 5 if va == TEXT else 3
        helpers.append(helper)
    r.update(start=VA, end=VA+130, source_offset=0, source_body_sha256=r.pop("raw_sha256"),
             caller=caller, relocations=fields, helpers=helpers, candidates=spans, matches=hits)
    inputs = [HERE/"build.sh", PREV/"build.sh", PREV/"census.py", PREV/"census.json"]
    output = dict(target_sha256=q["SHA"], records=[r],
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs})
    print("One match among", len(spans), "FDEs, 118 flips and 3 wrong destinations rejected")
    return (json.dumps(output, indent=2, sort_keys=True)+"\n").encode(), raw


def build_delta(records, bodies_sha, census_sha):
    r, = records
    require(r["matches"] == [VA] and r["source_body_sha256"] == bodies_sha, "registration")
    path = HERE.relative_to(ROOT).as_posix()
    source, evidence = path+"/bodies.bin", path+"/census.json"
    row = dict(id=WINDOW_PREFIX+format(VA, "x"), component="info-api", dependency="vendored-crates",
               target="node115", start=VA, end=r["end"], evidence=evidence,
               label="L4 direct-buffer MessagePack Boolean order fields",
               source_kind="rmp-serde 1.3.0 via the independent L4 order projection",
               boundary_basis="Whole #115 FDE, three direct calls, full Rust STT_FUNC, CIE and CFI",
               target_body_sha256=r["target_sha256"],
               source=dict(path=source, encoding="binary", offset=0, body_sha256=bodies_sha),
               relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[row], evidence_sha256={source: bodies_sha, evidence: census_sha})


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
