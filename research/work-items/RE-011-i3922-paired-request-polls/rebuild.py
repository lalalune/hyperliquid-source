"""RE-011 #3922. Compare four complete two-argument polls and their unwind paths. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-011-node115-evm-rpc-identity-batch-7"))
import verify as plain
from verify import (DEPS, ELFFile, SHA, batch6, digest, references, require, source_tables)
import unwind_compare_115 as unwind
import vaults_registry_i3925 as registry

DOC, BIN = HERE / "records.json", HERE / "polls.bin"
HANDLERS = HERE.parent / "RE-011-node115-evm-rpc-identity-batch-5/records.json"
INPUTS = [*plain.INPUTS[1:], Path(plain.__file__), HANDLERS, HERE/"service.rs", HERE/"harness.rs"]
# Object decoder, argument pair and jump table base. Handler vtables come from batch 5.
POLLS = {
    0x2d04540: ("block_hash", 0x1d73290, "hash", "full", 0x60fa68),
    0x2d058b0: ("block_number", 0x1d73840, "number", "full", 0x60faa8),
    0x2d07e10: ("tx_number", 0x1d73c80, "number", "index", 0x60fb08),
    0x2d0ab90: ("tx_hash", 0x1d74c50, "hash", "index", 0x60fb88),
}
ARGS = {
    "hash": ("B256", 0x2d0fc60, 0x459eb4, 0x459e40),
    "number": ("BlockNumberOrTag", 0x2d10a60, 0x617f29, 0x450610),
    "index": ("Index", 0x2d10750, 0x617ea6, 0x617f7f),
    "full": ("bool", 0x2d0fff0, 0x459f88, 0x459f08),
}
GOT = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x64df508: "memcpy", 0x64e1360: 0x1681e80,
       0x64e1368: 0x1681e60, 0x64e21a8: 0x2f1e1e0, 0x64e21b0: 0x2f1dfe0,
       0x64e6eb8: 0x5a8d150}
DECODES = """
impl Decode for bool { fn value()->Self {black_box(false)} }
impl Decode for u64 { fn value()->Self {black_box(0)} }
"""


def build(weight):
    cache = ROOT / "work/regdeps/release"
    deps = cache / "deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-L", f"dependency={deps}", "-L", ".",
             "--extern", f"support={cache}/libsupport.rlib"]
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        for src in INPUTS:
            if src.suffix != ".rs" or src == DEPS/"support.rs":
                continue
            text = src.read_text(encoding="utf-8")
            if src.parent == plain.CRATE:
                text = text.replace("node115_block_number_text::", "crate::node115_block_number_text::")
            if src.name == "rpc.rs":
                text += DECODES
            (path / ("block_number.rs" if src == plain.NUMBER else src.name)).write_text(text, encoding="utf-8")
        (path/"main.rs").write_text(plain.MAIN, encoding="utf-8")
        rpc = ["--extern", "rpc=librpc.rlib"]
        commands = [
            ["--crate-type=rlib", "--crate-name=rpc", "rpc.rs"],
            [*rpc, "--crate-type=rlib", "--crate-name=service", "service.rs",
             f"-Cllvm-args=-likely-branch-weight={weight}"],
            ["--extern", "service=libservice.rlib", *rpc, "--crate-type=rlib",
             "--crate-name=model", "harness.rs"],
            ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model=libmodel.rlib",
             "--crate-name=app", "-Clto=thin", "-Csave-temps", "-Clinker=true", "main.rs"]]
        for cmd in commands:
            subprocess.run([*flags, *cmd], cwd=path, check=True)
        tables, external, found = {}, set(), {}
        for obj in path.glob("app.*.rcgu.o"):
            if not obj.name.startswith(("app.rpc.", "app.service.", "app.model.")):
                continue
            data = obj.read_bytes()
            elf = ELFFile(io.BytesIO(data))
            syms = elf.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                idx = s["st_shndx"]
                if not isinstance(idx, int):
                    continue
                if obj.name.startswith("app.rpc."):
                    external.add(s.name)
                if obj.name.startswith("app.service.") and s.name.startswith("anon.") and s["st_size"] == 32:
                    sec = elf.get_section(idx)
                    rel = elf.get_section_by_name(".rela"+sec.name)
                    if rel:
                        tables[s.name] = sec.data(), [(r["r_offset"], r["r_info_type"], r["r_addend"],
                            syms.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
            if not obj.name.startswith("app.model."):
                continue
            unit = unwind.Object(data)
            for names, sec, pos, size in unit.functions():
                name = names[0]
                if "request_poll5serve28" not in name or "drop_in_place" in name:
                    continue
                refs = references(data, name)
                key, = {s.split("Server..")[1].split("..")[0] for *_, s in refs
                        if "drop_in_place$LT$service..Server.." in s}
                require(key not in found and pos == 0, "duplicate poll or nonzero offset")
                code, mask = unit.body(sec, pos, size)
                require(sorted(mask) == sorted((x, 4) for x, *_ in refs), "object relocation coverage")
                found[key] = name, code, refs, unit.frame(sec, pos), source_tables(data, name)
        require(set(found) == {p[0] for p in POLLS.values()}, "method set")
        return found, tables, external


def read(t, addr, size, section=".rodata"):
    pos = t._offset(section, addr)
    require(t._offset(section, addr+size-1) == pos+size-1, "section extent")
    return t.data[pos:pos+size]


def pointer(t, addr):
    return int(t.slots[addr], 16)


def check_targets(t):
    elf = ELFFile(io.BytesIO(t.data))
    symbols = elf.get_section_by_name(".dynsym")
    imports = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 6}
    for slot, dest in GOT.items():
        actual = imports[slot] if isinstance(dest, str) else pointer(t, slot)
        require(actual == dest, "GOT")
    for addr, file, line, col in [(0x6450c08, b"jsonrpsee-core/src/server/rpc_module.rs", 634, 18),
                                  (0x6452e68, b"evm_rpc/src/evm_rpc.rs", 94, 1)]:
        size, y, x = struct.unpack("<QII", read(t, addr+8, 16, ".data.rel.ro"))
        require((y, x) == (line, col) and read(t, pointer(t, addr), size).endswith(file), "panic site")
    require(read(t, plain.PENDING, 16) == bytes([4]+[0]*15), "pending value")


def vtable(t, va, drop, size, poll):
    require(pointer(t, va) == drop and pointer(t, va+24) == poll, "vtable functions")
    require(drop in t.fdes and poll in t.fdes, "indirect extents")
    raw = read(t, va, 32, ".data.rel.ro")
    require(raw == struct.pack("<4Q", 0, size, 8, 0), "vtable layout")
    return raw


def bindings(t, start, name, refs, tables, external, handler):
    key, parser, first, second, jump = POLLS[start]
    decoders, literals = [], []
    for arg in (first, second):
        ty, decoder, text, typ = ARGS[arg]
        decoders.append(decoder)
        literals.extend([text, typ])
        require(read(t, text, len(arg)) == arg.encode() and read(t, typ, len(ty)) == ty.encode(), "names")
    locations = [x for x in plain.LOCATIONS for _ in range(2)]
    jumps = [-4, 12]
    fixed = {**plain.FIXED, "rpc10from_trait": parser,
             "MethodResponse8response": 0x22d0ca0 if second == "full" else 0x22d5be0,
             f"Server..{key}..": handler["start"], f"model..{key}..register..": 0x2df5910,
             "log_fail_parse17h": 0x64e21b0, "28panic_const_async_fn_resumed": 0x64e1368}
    fields, table = [], None
    for offset, kind, addend, symbol in sorted(refs):
        require(kind in (2, 4, 9) and (addend == -4 or symbol == ".rodata."+name), "RELA")
        if symbol == ".rodata."+name:
            require(addend == jumps.pop(0), "jump order")
            va = jump
        elif symbol.startswith("anon."):
            va = int(handler["table"], 16)
            raw, rels = tables[symbol]
            require(raw == vtable(t, va, handler["start"], handler["frame_size"],
                                   int(handler["handler"], 16)), "compiled vtable")
            require([r[:3] for r in rels] == [(0, 1, 0), (24, 1, 0)]
                    and rels[0][3] in [s for *_, s in refs] and key in rels[1][3], "table relocations")
            table = dict(va=va, size=handler["frame_size"], drop=handler["start"],
                         poll=handler["handler"], relocations=rels)
        elif ".data.rel.ro" in symbol:
            va = locations.pop(0)
        elif ".LCPI" in symbol:
            va = plain.PENDING
        elif "anon." in symbol:
            va = literals.pop(0)
        elif "rpc8Sequence4next" in symbol:
            va = decoders.pop(0)
        elif "RawTable$LT$T$C$A$GT$$u20$as$u20$core..ops..drop" in symbol:
            va = 0x2f19d90 if symbol in external else 0x2a030a0
        else:
            va, = [v for fragment, v in fixed.items() if fragment in symbol]
        require((kind == 9) == (va in GOT), "GOT reference")
        require(kind != 4 or va in t.fdes or va == 0x63f0a50, f"callee {va:#x}")
        fields.append(dict(offset=offset, kind=kind, addend=addend, symbol=symbol,
                           reference=va, destination=GOT.get(va, va)))
    require(table and not (locations or jumps or decoders or literals), "missing operand")
    return fields, table


def place(start, body, fields):
    placed = bytearray(body)
    for field in fields:
        off = field["offset"]
        struct.pack_into("<i", placed, off, field["reference"] + field["addend"] - start - off)
    return bytes(placed)


def compare(t, built):
    funcs, tables, external = built
    routes = {int(r["poll"], 16): r for r in json.loads((DEPS/"records.json").read_text(encoding="utf-8"))["routes"]
              if r["tag"]}
    owners = json.loads(HANDLERS.read_text(encoding="utf-8"))
    require(owners["target_sha256"] == SHA, "handler provenance")
    rows, blob, shared = [], bytearray(), {}
    for start, (key, _, _, _, jump) in POLLS.items():
        route = routes[start]
        method = route["method"]
        handler, = [r for r in owners["records"] if r["name"] == method]
        require(int(handler["request_poll"], 16) == start, "handler route")
        require(read(t, int(route["literal"], 16), len(method)) == method.encode(), "method literal")
        vtable(t, int(route["future"], 16), int(route["drop"], 16), 144, start)
        name, code, refs, frame, (jumps, sites) = funcs[key]
        target = t.frame(start)
        end = t.fdes[start]["end"]
        body = read(t, start, end-start, ".text")
        fields, table = bindings(t, start, name, refs, tables, external, handler)
        for f in fields:
            if f["kind"] in (4, 9):
                require(shared.setdefault(f["symbol"], f["reference"]) == f["reference"], "split symbol")
        stats = plain.measure(code, body, fields)
        require(place(start, code, fields) == body, f"{key} placement")
        mode = unwind.cause(frame, target)
        require(mode in ("equal", "padding") and frame["sites"] == target["sites"]
                and frame["filters"] == target["filters"] and frame["range"] == len(code), "unwind")
        require(sites == [list(x[:3]) for x in target["sites"]], "LSDA ranges")
        expected = [va + delta - start for va in (jump, jump+16)
                    for delta in struct.unpack("<4i", read(t, va, 16))]
        require(jumps == expected and all(0 <= j < len(code) for j in jumps), "jump targets")
        same = [a for a, rec in t.fdes.items() if rec["end"]-a == len(code)]
        matches = [a for a in same if batch6.compare(code, read(t, a, len(code), ".text"),
                                                    fields)["relocation_qualified"]]
        require(matches == [start], "twin")
        plain.rejected(code[:-1], body, fields)
        plain.rejected(bytes([code[0]^1])+code[1:], body, fields)
        plain.rejected(code, body, fields[1:])
        swapped = [dict(f) for f in fields]
        left, right = [f for f in swapped if "rpc8Sequence4next" in f["symbol"]]
        left["reference"], right["reference"] = right["reference"], left["reference"]
        wrong = place(start, code, swapped)
        require(wrong != body and plain.measure(code, wrong, fields)["relocation_qualified"], "decoder swap")
        rows.append(dict(start=start, end=end, method=method, route=route, handler=table, symbol=name,
                         fde=t.fdes[start], source_offset=len(blob), source_body_sha256=digest(code),
                         target_body_sha256=digest(body), placed_sha256=digest(place(start, code, fields)),
                         relocations=fields, jump_offsets=jumps, unwind=mode, sites=target["sites"],
                         cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(), lsda=target["lsda"].hex(),
                         filters=target["filters"], equal_length=len(same), matches=matches, comparison=stats))
        blob.extend(code)
    return rows, bytes(blob)


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for i, row in enumerate(rows):
        a, end = row["start"], row["end"]
        ident = f"node115-i3922-paired-request-{a:x}"
        for w in current:
            if w["target"] == "node115" and w["start"] < end and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        windows.append(dict(id=ident, component="evm-rpc", target="node115", start=a, end=end,
            label=f"{row['method']} request poll ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind="First-party Rust request poll with modeled RPC and handler boundaries",
            boundary_basis="Full FDE, registration and handler vtables, jump tables and LSDA in rebuild.py",
            evidence=proof, relocations=dict(path=proof, pointer=["records", i, "relocations"])))
    registry.upsert_windows(windows, shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    target = unwind.load_target()
    require(digest(target.data) == SHA, "node")
    check_targets(target)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, "Linux node #115", SHA, compiler)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS/"Cargo.toml", "--target-dir", ROOT/"work/regdeps", "-j4"], check=True)
    rows, blob = compare(target, build(1500))
    require((rows, blob) == compare(target, build(1500)), "second build")
    other = build(1570)[0]
    controls = {}
    for r in rows:
        a = r["start"]
        key = POLLS[a][0]
        _, code, refs, frame, _ = other[key]
        masks = [dict(offset=x, kind=k, addend=y) for x, k, y, _ in refs]
        delta = batch6.compare(code, read(target, a, r["end"]-a, ".text"), masks)
        require(not delta["relocation_qualified"] and frame["sites"] != r["sites"], "weight control")
        controls[key] = dict(sha256=digest(code), differences=delta["non_relocation_difference_offsets"],
                             sites=[(s, t) for s, t in zip(frame["sites"], r["sites"], strict=True) if s != t])
        print(hex(a), hex(r["end"]), key, len(code), r["comparison"]["raw_equal_bytes"],
              r["comparison"]["equal_non_relocation_bytes"], len(r["relocations"]), r["unwind"],
              len(r["sites"]), "unique of", r["equal_length"], "1570 differences", controls[key]["differences"])
    totals = batch6.summarize([r["comparison"] for r in rows])
    print(totals)
    print("two builds agree", digest(blob))
    print("rejected short body, opcode, omitted field, swapped decoders and alternative weight")
    doc = dict(packet=HERE.name, target_sha256=SHA, component="evm-rpc", issue=3922, compiler=compiler,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               totals=totals, records=rows, controls=controls)
    raw = (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, "packet drift")
    if args.register:
        register(rows)


if __name__ == "__main__":
    main()
