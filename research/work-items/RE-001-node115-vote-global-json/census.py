"""RE-001 #3929. Static VoteGlobalAction comparisons for an indented JSON writer."""
import argparse
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-010-alt-action-serializers"
LIB = runpy.run_path(str(BASE/"rebuild.py"))
COMMON = runpy.run_path(str(HERE.parent/"RE-001-node115-map-choice-drops/census.py"))
from vaults_registry_i3925 import load, upsert_windows

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = {0x28f20d0: ("PrettyFormatter", 0x5fcce4, [0x25644ed, 0x2899472], 80)}
HARNESS = HERE.parent/"RE-002-i3929-p12-vote-action-pretty-json/harness/src"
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
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == 7646
              and sym["st_value"] == 0 and elf.get_section(sym["st_shndx"])["sh_size"] == 7646,
              "whole compiler section")
        off, = [r["r_offset"] for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                if r["r_info_type"] == 2 and r["r_addend"] == 0
                and symbols.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
        src = COMMON["frame_at"](elf.get_section_by_name(".eh_frame").data(), off-8)
        dst = COMMON["frame_at"](image.data, frame["fde"])
        check(frame["lsda"] is None and src[12:17] == dst[12:17] == struct.pack("<IB", 7646, 0)
              and src[17:].rstrip(bytes(1)) == dst[17:].rstrip(bytes(1)), "CFI")
        return [src.hex(), dst.hex()]


def check_body(a, source, raw, fields, addresses):
    result = LIB["compare"](source, raw, fields)
    check(result["relocation_qualified"], "instructions")
    offsets = [f["offset"] for f in fields]
    if len(set(offsets)) != len(offsets): raise ValueError("duplicate field offset")
    for f, dest in zip(fields, addresses, strict=True):
        COMMON["destination"](raw, a, f["offset"], dest)
    return result


def analyze(image, deps, frames, ledger):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        subprocess.run(["bash", HERE/"build.sh", d, deps], check=True)
        funcs, roots, duplicate = {}, {}, set()
        for p in sorted(Path(d).glob("test.*.rcgu.o")):
            if not p.read_bytes().startswith(b"\x7fELF"):
                continue
            for name, code, refs in LIB["read_object"](p)[0]:
                if "VoteGlobalAction" in name and "9serialize" in name and len(code) == 7646:
                    roots[name] = p
                if name in funcs:
                    duplicate.add(name)
                funcs[name] = (code, refs)
        check(len(roots) == 1, "expected one serializer")
        rows, blob = [], b""
        for a, (writer, table, sites, count) in CASES.items():
            frame, = [r for r in frames if r["start"] == a]
            check(frame["end"] == ledger[a] == a+7646, "S3 and FDE")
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
                                  and all(0 <= x < 7646 for x in value), "variant table")
                            tables.append(value)
                check(len(strings) == 128 and len(tables) == 1 and len(fields) == 302
                      and len(bindings) == 77 and len(indirect) == 1
                      and sum(len(b["sites"]) for b in bindings.values()) == 172,
                      "serializer operands")
                scored[hits] = (name, source, fields, addresses, bindings, strings, tables[0])
            check(sorted(scored) == [count], "helper comparisons")
            name, source, fields, addresses, bindings, strings, offsets = scored[count]
            metrics = check_body(a, source, raw, fields, addresses)
            for bad in (raw[:-1], bytes([raw[0]^1])+raw[1:]):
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
            rows.append(dict(**frame, writer=writer, symbol=name, relocations=fields, destinations=addresses,
                             helpers=bindings, matching_calls=count, indirect=indirect,
                             literals=strings, table=table, variant_offsets=offsets, callers=calls,
                             frames=cfi(roots[name], name, image, frame), source_offset=len(blob),
                             source_body_sha256=sha(source), target_body_sha256=sha(raw), **metrics))
            blob += source
        check(len(blob) == 7646, "one body")
        return rows, blob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/vote-json-deps")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = LIB["Image"](LIB["NODE"].read_bytes())
    check(sha(image.data) == DIGEST, "target")
    _, frames = LIB["eh_frame_records"](image.data)
    with (HERE.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"],16):int(r["end_va"],16) for r in csv.DictReader(f,delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    deps = args.target_dir.resolve()
    manifest = BASE/"harness/Cargo.toml"
    subprocess.run(CARGO.split()+["--manifest-path", manifest, "--target-dir", deps],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16"),
                   check=True)
    rows, blob = analyze(image, deps, frames, ledger)
    check((rows, blob) == analyze(image, deps, frames, ledger), "rebuild")
    files = [manifest, manifest.with_suffix(".lock"), BASE/"rebuild.py",
             HARNESS/"vote_action.rs", HARNESS/"main.rs",
             HERE/"vote_action.patch", HERE/"main.patch", HERE/"build.sh"]
    doc = dict(target_sha256=DIGEST, records=rows, cargo=CARGO,
               compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in files})
    record = (json.dumps(doc, separators=(",", ":"))+"\n").encode()
    if args.record:
        BIN.write_bytes(blob)
        DOC.write_bytes(record)
    check(blob == BIN.read_bytes() and record == DOC.read_bytes(), "stale replay")
    print("RE-001 #115", DIGEST, "two identical comparisons")
    windows = []
    for i,r in enumerate(rows):
        a = r["start"]
        print(hex(a), r["writer"], r["raw_equal_bytes"], "/ 7646 raw,", r["equal_non_relocation_bytes"],
              "outside 302 fields, checked 128 strings, table of 114 and", r["matching_calls"], "/ 172 direct transfers by body")
        windows.append(dict(id=f"node115-vote-global-json-{a:x}", component="action-wire", target="node115",
            start=a, end=r["end"], label="VoteGlobalAction Serialize, serde_json "+r["writer"],
            source_kind="Rust 1.95.0 ThinLTO action serializer",
            boundary_basis="Complete symbol and FDE with CFI, caller edges, 114 offsets and 128 literals",
            target_body_sha256=r["target_body_sha256"], evidence=str(DOC.relative_to(ROOT)),
            source=dict(path=str(BIN.relative_to(ROOT)), encoding="binary", offset=r["source_offset"],
                        length=7646, body_sha256=r["source_body_sha256"]),
            relocations=dict(path=str(DOC.relative_to(ROOT)), pointer=["records",i,"relocations"])))
    print("Rejected truncations, flipped opcodes and 302 redirected operands")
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
