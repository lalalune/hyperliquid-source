"""RE-005 #3912. VoteGlobalAction indented JSON at 0x53bda70.

Derived from the MIT RE-001-node115-vote-global-json verifier. The earlier
writer is an extent control only. The two callers, dispatch table, strings,
symbol bindings, masks, CFI and comparisons are taken from this instance.
"""
import argparse
import csv
from hashlib import sha256
import json
import io
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = (ROOT/"research/work-items") / "RE-010-alt-action-serializers"
LIB = runpy.run_path(str(BASE/"rebuild.py"))
COMMON = runpy.run_path(str((ROOT/"research/work-items")/"RE-001-node115-map-choice-drops/census.py"))
from vaults_registry_i3925 import load, upsert_windows

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = {0x53bda70: ("PrettyFormatter", 0x9233d4, [0x50069bd, 0x5365392], 80)}
HARNESS = (ROOT/"research/work-items")/"RE-002-i3929-p12-vote-action-pretty-json/harness/src"
CARGO = ("cargo +1.95.0 build -j3 --release --offline --locked --target x86_64-unknown-linux-gnu "
         "-p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator")
BIN, DOC = HERE/"bodies.bin", HERE/"census.json"


def sha(b):
    return sha256(b).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def cfi(path, name, image, frame):
    with path.open("rb") as f:
        elf = ELFFile(f)
        symbols = elf.get_section_by_name(".symtab")
        sym, = symbols.get_symbol_by_name(name)
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == 7624
              and sym["st_value"] == 0 and elf.get_section(sym["st_shndx"])["sh_size"] == 7624,
              "whole compiler section")
        off, = [r["r_offset"] for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                if r["r_info_type"] == 2 and r["r_addend"] == 0
                and symbols.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
        src = COMMON["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
        dst = COMMON["frame_at"](image.data, frame["fde"])
        check(frame["lsda"] is None and src[12:17] == dst[12:17] == struct.pack("<IB", 7624, 0)
              and src[17:].rstrip(bytes(1)) == dst[17:].rstrip(bytes(1)), "CFI")
        return [src.hex(), dst.hex()]


def check_body(a, source, raw, fields, addresses):
    check(len(source) == len(raw), "extent")
    result = LIB["compare"](source, raw, fields)
    check(result["relocation_qualified"], "instructions")
    for f, dest in zip(fields, addresses, strict=True):
        COMMON["destination"](raw, a, f["offset"], dest)
    return result


LOCATIONS = {
    0x64a8048: (2032, 9), 0x64a8090: (1989, 9), 0x64a80a8: (510, 42),
    0x64a80c0: (606, 42), 0x64a80d8: (747, 42), 0x64a80f0: (768, 42),
}
SLOTS = {0x64df508: ("memcpy", "memcpy"), 0x64df730: ("5panic", 0x1680e60),
         0x64df848: ("24panic_const_sub_overflow", 0x1681e40)}


def location(obj, name, offset, image, address, dynamic):
    symbols = obj.get_section_by_name(".symtab")
    function, = symbols.get_symbol_by_name(name)
    sec = obj.get_section(function["st_shndx"])
    field, = [r for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()
              if r["r_offset"] == function["st_value"] + offset]
    sym = symbols.get_symbol(field["r_info_sym"])
    loc = obj.get_section(sym["st_shndx"])
    check(field["r_info_type"] == 2 and field["r_addend"] == -4 and sym["st_value"] == 0, "PC32")
    ptr, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
    check(ptr["r_info_type"] == 1 and ptr["r_offset"] == 0, "location pointer")
    file = symbols.get_symbol(ptr["r_info_sym"])
    start = file["st_value"] + ptr["r_addend"]
    file_data = obj.get_section(file["st_shndx"]).data()
    zero, n, line, col = struct.unpack("<QQII", loc.data())
    raw, length, y, x = struct.unpack("<QQII", image.at(address, 24))
    check(zero == raw == 0 and (line, col) == (y, x) == LOCATIONS[address], "location coordinates")
    check(file_data[start:start+n].endswith(b"/serde_json-1.0.154/src/ser.rs")
          and dynamic[address] == 0x449ad3 and length == 59
          and image.at(dynamic[address], length).endswith(b"/serde_json/src/ser.rs"), "serializer file")
    return [line, col]


def helper_edges(image, bindings, funcs, paths):
    with LIB["NODE"].open("rb") as f:
        node = ELFFile(f)
        rel = node.get_section_by_name(".rela.dyn")
        symbols = node.get_section(rel["sh_link"])
        dynamic = {r["r_offset"]: r["r_addend"] if r["r_info_type"] == 8
                   else symbols.get_symbol(r["r_info_sym"]).name
                   for r in rel.iter_relocations() if r["r_info_type"] in (6, 8)
                   and (r["r_offset"] in LOCATIONS or r["r_offset"] in SLOTS)}
    locations, slots, literals, callees = set(), set(), 0, set()
    objects = {}
    for name, entry in bindings.items():
        if not entry["equal_outside_fields"]:
            continue
        path = paths[name]
        if path not in objects:
            objects[path] = ELFFile(io.BytesIO(path.read_bytes()))
        obj = objects[path]
        a = entry["destination"]
        code, refs = funcs[name]
        masks = [m for m, _ in refs]
        check(LIB["compare"](code, image.body(a), masks)["relocation_qualified"], "helper")
        edges = entry["edges"] = []
        for field, (kind, value) in refs:
            offset = field["offset"]
            dest = image.operand(a, offset)
            check(field["addend"] == -4 and code[offset:offset+4] == bytes(4), "helper operand")
            edge = dict(field, destination=dest)
            if kind == "data":
                edge["site"] = location(obj, name, offset, image, dest, dynamic)
                locations.add(dest)
            elif kind == "bytes":
                check(field["kind"] == 2 and LIB["refers"](image, a, offset, (kind, value)), "helper literal")
                edge["text"] = bytes.fromhex(value).decode()
                literals += 1
            elif kind == "symbol" and field["kind"] == 9:
                suffix, expected = SLOTS[dest]
                check(dynamic[dest] == expected and value.endswith(suffix), "helper slot")
                edge.update(symbol=value, pointee=expected)
                slots.add(dest)
            else:
                check(kind == "symbol" and field["kind"] == 4
                      and (code[offset-1] in (0xe8, 0xe9) or code[offset-2:offset] == b"\x0f\x85")
                      and dest in image.ends, "nested transfer")
                edge.update(symbol=value, target_size=len(image.body(dest)))
                callees.add(dest)
            edges.append(edge)
    check(locations == set(LOCATIONS) and slots == set(SLOTS) and literals == 31, "helper references")
    return len(callees)


def analyze(image, deps, frames, ledger):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        subprocess.run(["bash", HERE/"build.sh", d, deps], check=True)
        paths = {}
        funcs, roots, duplicate = {}, {}, set()
        for p in sorted(Path(d).glob("test.*.rcgu.o")):
            if not p.read_bytes().startswith(b"\x7fELF"):
                continue
            for name, code, refs in LIB["read_object"](p)[0]:
                if "VoteGlobalAction" in name and "9serialize" in name and len(code) == 7624:
                    roots[name] = p
                if name in funcs:
                    duplicate.add(name)
                paths[name] = p
                funcs[name] = (code, refs)
        check(len(roots) == 1 and "PrettyFormatter" in next(iter(roots)), "expected one serializer")
        rows, blob = [], b""
        for a, (writer, table, sites, count) in CASES.items():
            frame, = [r for r in frames if r["start"] == a]
            check(frame["end"] == ledger[a] == a+7624, "S3 and FDE")
            raw = image.body(a)
            with LIB["NODE"].open("rb") as node:
                rela = ELFFile(node).get_section_by_name(".rela.dyn").data()
                ptr, = [v for slot, typ, v in struct.iter_unpack("<QQq", rela)
                        if slot == 0x64e13c8 and typ == 8]
                check(ptr == 0x5c54780, "error writer GOT")
            indirect = []
            scored = {}
            for name in roots:
                # ThinLTO can specialize local copies with the same mangled name.
                local = {k: (code, refs) for k, code, refs in LIB["read_object"](roots[name])[0]}
                funcs.update(local)
                paths.update({symbol: roots[name] for symbol in local})
                source, refs = local[name]
                bindings, fields, addresses, strings = {}, [], [], []
                hits, tables = 0, []
                for f, (kind, value) in refs:
                    off = f["offset"]
                    check(f["addend"] == -4 and source[off:off+4] == bytes(4), "RELA")
                    dest = image.operand(a, off)
                    fields.append(f)
                    addresses.append(dest)
                    if kind == "symbol":
                        check(value in local or value not in duplicate, "unresolved local copy")
                    if kind == "symbol" and f["kind"] == 9:
                        check(source[off-2:off] == b"\xff\x25" and dest == 0x64e13c8
                              and "Error2io" in value, "GOT tail")
                        code, children = funcs[value]
                        helper = LIB["compare"](code, image.body(ptr), [r for r,_ in children])
                        check(helper["relocation_qualified"] and len(code) == 120, "Error::io")
                        indirect.append(dict(slot=dest, pointee=ptr, name=value, comparison=helper))
                    elif kind == "symbol":
                        check(f["kind"] == 4 and source[off-1] in (0xe8,0xe9) and dest in image.ends, "call")
                        code, children = funcs[value]
                        mask = {j for child, _ in children for j in range(child["offset"], child["offset"]+4)}
                        native = image.body(dest)
                        equal = len(code) == len(native) and all(i in mask or x == y
                            for i, (x, y) in enumerate(zip(code, native)))
                        hits += int(equal)
                        info = bindings.setdefault(value, dict(destination=dest, source_bytes=len(code),
                            target_bytes=len(native), source_sha256=sha(code), target_sha256=sha(native),
                            equal_outside_fields=equal, sites=[]))
                        check(info["destination"] == dest, "inconsistent callee")
                        info["sites"].append(off)
                    else:
                        check(f["kind"] == 2 and LIB["refers"](image, a, off, (kind, value)), "data reference")
                        if kind == "bytes":
                            strings.append([off, bytes.fromhex(value).decode()])
                        else:
                            check(dest == table and kind == "table" and len(value) == 114
                                  and all(0 <= x < 7624 for x in value), "variant table")
                            tables.append(value)
                check(len(strings) == 125 and len(tables) == 1 and len(fields) == 299
                      and len(bindings) == 77 and len(indirect) == 1
                      and sum(len(b["sites"]) for b in bindings.values()) == 172,
                      "serializer operands")
                scored[hits] = (name, source, fields, addresses, bindings, strings, tables[0])
            check(sorted(scored) == [count], "helper comparisons")
            name, source, fields, addresses, bindings, strings, offsets = scored[count]
            check(len({x["destination"] for x in bindings.values()}) == 77 and
                  sum(x["equal_outside_fields"] for x in bindings.values()) == 23, "helper identities")
            check([(parent, len(image.body(parent))) for parent in (0x28f20d0, 0x46b9320)]
                  == [(0x28f20d0, 7646), (0x46b9320, 6937)], "other writers")
            check(len(image.body(0x50066a0)) == 1867 and len(image.body(0x53651e0)) == 1017,
                  "caller extents")
            nested = helper_edges(image, bindings, funcs, paths)
            metrics = check_body(a, source, raw, fields, addresses)
            for bad in (raw[:-1], raw+b"\x00", image.body(0x28f20d0), image.body(0x46b9320),
                        bytes([raw[0]^1])+raw[1:]):
                try:
                    check_body(a, source, bad, fields, addresses)
                except ValueError:
                    continue
                raise ValueError("accepted extent or opcode corruption")
            for field, dest in zip(fields, addresses, strict=True):
                off = field["offset"]
                bad = bytearray(raw)
                bad[off] ^= 1
                try:
                    COMMON["destination"](bad, a, off, dest)
                except ValueError:
                    continue
                raise ValueError("accepted redirect")
            calls = []
            for site in sites:
                parent, = [r for r in frames if r["start"] <= site < r["end"]]
                ins = COMMON["capstone"].Cs(COMMON["capstone"].CS_ARCH_X86, COMMON["capstone"].CS_MODE_64)
                op, = [i for i in ins.disasm(image.body(parent["start"]), parent["start"]) if i.address == site]
                check(op.mnemonic == "call" and op.op_str == hex(a), "caller")
                calls.append([parent["start"], site, op.bytes.hex()])
            check([c[0] for c in calls] == [0x50066a0, 0x53651e0], "inbound callers")
            rows.append(dict(**frame, writer=writer, symbol=name, relocations=fields, destinations=addresses,
                             helpers=bindings, nested_destinations=nested, matching_calls=count, indirect=indirect,
                             literals=strings, table=table, variant_offsets=offsets, callers=calls,
                             frames=cfi(roots[name], name, image, frame), source_offset=len(blob),
                             source_body_sha256=sha(source), target_body_sha256=sha(raw), **metrics))
            blob += source
        check(len(blob) == 7624, "one body")
        return rows, blob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/vote-pretty-53bda70")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    check(not args.record or not args.register, "separate capture and registration")
    image = LIB["Image"](LIB["NODE"].read_bytes())
    check(sha(image.data) == DIGEST, "target")
    _, frames = LIB["eh_frame_records"](image.data)
    with ((ROOT/"research/work-items")/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"],16):int(r["end_va"],16) for r in csv.DictReader(f,delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    deps = args.target_dir.resolve()
    manifest = BASE/"harness/Cargo.toml"
    subprocess.run(CARGO.split()+["--manifest-path", manifest, "--target-dir", deps],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16"),
                   check=True)
    rows, blob = analyze(image, deps, frames, ledger)
    check((rows, blob) == analyze(image, deps, frames, ledger), "rebuild")
    for threshold, size in [(280, 7619), (360, 7632)]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            subprocess.run(["bash", HERE/"build.sh", d, deps, str(threshold)], check=True)
            candidates = [code for path in Path(d).glob("test.*.rcgu.o")
                          if path.read_bytes().startswith(b"\x7fELF")
                          for name, code, _ in LIB["read_object"](path)[0]
                          if name == rows[0]["symbol"]]
            check(len(candidates) == 1 and len(candidates[0]) == size, "threshold control")
            print("threshold", threshold, size, sha(candidates[0]))
    files = [manifest, manifest.with_suffix(".lock"), BASE/"rebuild.py",
             HARNESS/"vote_action.rs", HARNESS/"main.rs",
             HERE/"vote_action.patch", HERE/"main.patch", HERE/"build.sh"]
    doc = dict(target_sha256=DIGEST, records=rows, cargo=CARGO,
               compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),
               inputs={str(p.relative_to(ROOT)) if p.parent != HERE else p.name: sha(p.read_bytes()) for p in files})
    record = (json.dumps(doc, separators=(",", ":"), sort_keys=True)+"\n").encode()
    if args.record:
        BIN.write_bytes(blob)
        DOC.write_bytes(record)
    check(blob == BIN.read_bytes() and record == DOC.read_bytes(), "stale replay")
    print("RE-005 #115", DIGEST, "two identical comparisons")
    windows = []
    for i,r in enumerate(rows):
        a = r["start"]
        print(hex(a), r["writer"], r["raw_equal_bytes"], "/ 7624 raw,", r["equal_non_relocation_bytes"],
              "outside 299 fields, checked 125 strings, table of 114 and", r["matching_calls"], "/ 172 direct transfers by body")
        print("23 matched helpers,", sum(len(x.get("edges", [])) for x in r["helpers"].values()),
              "operands, 31 literals, six source locations, three slots,", r["nested_destinations"], "nested destinations")
        windows.append(dict(id=f"node115-aw-vote-pretty-{a:x}", component="action-wire", target="node115",
            start=a, end=r["end"], label="VoteGlobalAction Serialize, serde_json "+r["writer"],
            source_kind="Rust 1.95.0 ThinLTO action serializer",
            boundary_basis="Complete symbol and FDE with CFI, caller edges, 114 offsets and 125 literals",
            target_body_sha256=r["target_body_sha256"], evidence=str(DOC.relative_to(ROOT)),
            source=dict(path=str(BIN.relative_to(ROOT)), encoding="binary", offset=r["source_offset"],
                        length=7624, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=str(DOC.relative_to(ROOT)), pointer=["records",i,"relocations"])))
    print("Rejected truncation, extension, two distinct writers, opcode flip and 299 redirected operands")
    if not args.record:
        registry = load()
        pins = {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in (BIN,DOC)}
        for w in windows:
            hits = [r for r in registry["windows"] if r["target"]=="node115"
                    and r["start"] < w["end"] and w["start"] < r["end"]]
            check(hits == [w] or (args.register and not hits), "overlap")
        if args.register:
            upsert_windows(windows, shard="research/byte-windows/fp-action-wire.json", evidence=pins)
        else:
            check(pins.items() <= registry["evidence_sha256"].items(), "pins")


if __name__ == "__main__":
    main()
