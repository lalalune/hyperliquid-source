"""Static Rust fallible receipt projection comparisons for #115. MIT."""
import argparse
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(PACKETS / "RE-011-node115-evm-rpc-identity-batch-7"))
import verify as plain
from verify import SHA, batch6, digest, references, require
import unwind_compare_115 as unwind
import vaults_registry_i3925 as registry

DOC, BIN = HERE/"records.json", HERE/"collect.bin"

DEPS = PACKETS/"RE-011-i3922-evm-rpc-server-macro"
CACHE = ROOT/"work/receipt-projection-deps"
INPUTS = [HERE/"collect.rs", HERE/"envelope.rs", HERE/"logs.rs", DEPS/"Cargo.toml", DEPS/"Cargo.lock", *sorted((DEPS/"src").glob("*.rs")),
          Path(plain.__file__), Path(batch6.__file__), Path(unwind.__file__)]
GOT = {0x64df6b8: 0x1680e80, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df508: "memcpy",
       0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df580: 0x635a790,
       0x64df588: 0x635a7a0, 0x64df590: 0x63577f0}
COMMON = {"alloy_rpc_types_eth..log..Log": 0x230bfa0,
          "panic_fmt": 0x64df6b8, "eip4844..TxEip4844": 0x29f0860, "eip7702..TxEip7702": 0x29f0920,
          "_rjem_sdallocx": 0x64df4a0, "panic_in_cleanup": 0x64df4c0,
          "_Unwind_Resume": 0x63f0a50, "memcpy": 0x64df508, "_rjem_mallocx": 0x64df590,
          "_rjem_rallocx": 0x64df580, "_rjem_realloc": 0x64df588, "handle_error": 0x64df498,
          "spec_from_iter": 0x231c200, "collect..Logs": 0x2311260, "Infallible": 0x2780300,
          "adapters..map..Map": 0x294cfc0, "into_iter..IntoIter": 0x2823430,
          "do_reserve_and_handle": 0x231e050, "finish_grow": 0x231dc90,
          "collect..Transaction": 0x27785d0, "vec..Vec$LT$collect..Reply": 0x22fa780,
          ".LCPI": 0x455730}
CASES = {0x29e6200: "ControlFlow", 0x2311260: "Vec<Log>", 0x230bfa0: "Log",
         0x2784a20: "try_process", 0x231c200: "spec_from_iter", 0x29e6570: "Result",
         0x2823430: "IntoIter", 0x22fa780: "Vec", 0x2780300: "Error",
         0x231e050: "reserve", 0x231dc90: "finish_grow",
         0x29e3f40: "envelope", 0x29f0860: "4844", 0x29f0920: "7702",
         0x27785d0: "iterator envelope"}
NEW = {0x29e6200: "rust-core", 0x2784a20: "rust-core", 0x231c200: "rust-alloc", 0x29e6570: "rust-core",
       0x29e3f40: "rust-core"}
TABLES = {0x29e6200: (0x600a60,), 0x29e3f40: (0x600a50, 0x602708, 0x64450b8),
          0x27785d0: (0x5f57c8, 0x5f73fb, 0x643b6e8)}


def table_data(t, data, name, refs, start):
    elf = plain.ELFFile(io.BytesIO(data))
    syms = elf.get_section_by_name(".symtab")
    table = TABLES[start][0]
    offsets = []
    for r in elf.get_section_by_name(".rela.rodata."+name).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        require(elf.get_section(sym["st_shndx"]).name == ".text."+name and
                r["r_info_type"] == 2 and r["r_offset"] == 4*len(offsets), "table relocation")
        offsets.append(sym["st_value"] + r["r_addend"] - r["r_offset"])
    off = t._offset(".rodata", table)
    require(len(offsets) == 4 and [table+v for v in struct.unpack_from("<4i", t.data, off)] ==
            [start+v for v in offsets], "switch destinations")
    if start == 0x29e6200:
        return dict(offsets=offsets)
    _, message, location = TABLES[start]
    msg, = {s for _, _, _, s in refs if s.startswith(".rodata..")}
    loc, = {s for _, _, _, s in refs if s.startswith(".data.rel.ro.")}
    text = elf.get_section_by_name(msg).data()
    off = t._offset(".rodata", message)
    require(text == t.data[off:off+len(text)] and text.endswith(b"invalid Once state"), "panic literal")
    raw = elf.get_section_by_name(loc).data()
    off = t._offset(".data.rel.ro", location)
    require(raw == t.data[off:off+24], "location bytes")
    rel, = elf.get_section_by_name(".rela"+loc).iter_relocations()
    require(rel["r_info_type"] == 1 and rel["r_offset"] == 0, "location relocation")
    sym = syms.get_symbol(rel["r_info_sym"])
    size, line, col = struct.unpack_from("<QII", raw, 8)
    offset = sym["st_value"] + rel["r_addend"]
    path = elf.get_section(sym["st_shndx"]).data()[offset:offset+size]
    off = t._offset(".rodata", int(t.slots[location], 16))
    require(path == t.data[off:off+size] and (line, col) == (91, 18), "panic location")
    return dict(offsets=offsets, message=text.decode(), path=path.decode(), line=line, column=col)


def build(control, t=None, envelope=None):
    deps = CACHE/"release/deps"
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-L", f"dependency={deps}"]
    logs = envelope == 0x29e6200
    if logs:
        flags.append("-Ccodegen-units=8")
        if control:
            flags.extend(["--cfg", "separate"])
    elif control:
        flags.extend(["--cfg", "earlier"])
    if not logs and envelope is not None:
        flags += ["-Ccodegen-units=1"] if envelope == 0x29e3f40 else ["--cfg", "inline_payloads"]
    for name in ("alloy_rpc_types_eth" if logs else "jsonrpsee_types" if envelope is None else "alloy_consensus", "tikv_jemallocator"):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        flags.extend(["--extern", f"{name}={lib}"])
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        shutil.copyfile(INPUTS[2 if logs else int(envelope is not None)], path/"collect.rs")
        subprocess.run([*flags, "-Csave-temps", "-Clinker=true", "-Clto=thin", "collect.rs"],
                       cwd=path, check=True)
        found = {}
        for obj in sorted(path.glob("collect.collect*.rcgu.o")):
            data = obj.read_bytes()
            unit = unwind.Object(data)
            for names, sec, pos, size in unit.functions():
                name = names[0]
                code, mask = unit.body(sec, pos, size)
                refs = references(data, name)
                require(pos == 0 and sorted(mask) == sorted((x, 4) for x, *_ in refs), "object mask")
                if "spec_from_iter" in name:
                    elf = plain.ELFFile(io.BytesIO(data))
                    literal, = {symbol for _, kind, _, symbol in refs if kind == 2}
                    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(literal)
                    off = sym["st_value"]
                    require(elf.get_section(sym["st_shndx"]).data()[off:off+16] == (3).to_bytes(16, "little"),
                            "source stop value")
                if logs and not control and "ControlFlow" in name:
                    details = table_data(t, data, name, refs, envelope)
                if envelope and "EthereumTxEnvelope" in name:
                    details = table_data(t, data, name, refs, envelope)
                found[name] = name, code, refs, unit.frame(sec, pos)
        if logs:
            flow, = [v for k, v in found.items() if "ControlFlow" in k]
            if control:
                return flow[1]
            vector, = [v for k, v in found.items() if "vec..Vec$LT$alloy_rpc_types_eth..log..Log" in k]
            leaf, = {symbol for row in (flow, vector) for *_, symbol in row[2]
                     if "alloy_rpc_types_eth..log..Log" in symbol}
            return {envelope: flow, 0x2311260: vector, 0x230bfa0: found[leaf]}, details
        if envelope:
            item, = [v for k, v in found.items() if "EthereumTxEnvelope" in k]
            result = {envelope: item}
            if envelope == 0x29e3f40:
                for _, kind, _, symbol in item[2]:
                    if kind == 4 and "TxEip" in symbol:
                        addr, = [v for f, v in COMMON.items() if f in symbol]
                        result[addr] = found[symbol]
            return result, details
        return choose(found)


def choose(found):
    paths = {}
    for addr, fragment in [(0x2784a20, "try_process"), (0x29e6570, "result..Result$LT$alloc..vec..Vec")]:
        paths[addr], = [item for name, item in found.items() if fragment in name]
    for parent, child in [(0x2784a20, 0x231c200), (0x2784a20, 0x2780300),
                          (0x231c200, 0x2823430), (0x231c200, 0x22fa780),
                          (0x231c200, 0x231e050), (0x231e050, 0x231dc90)]:
        key, = {s for *_, s in paths[parent][2] if any(f in s and va == child for f, va in COMMON.items())}
        paths[child] = found[key]
    return paths


def read(t, addr, size):
    pos = t._offset(".text", addr)
    require(t._offset(".text", addr+size-1) == pos+size-1, "text extent")
    return t.data[pos:pos+size]



def roots(t):
    elf = plain.ELFFile(io.BytesIO(t.data))
    symbols = elf.get_section_by_name(".dynsym")
    imports = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 6}
    for slot, dest in GOT.items():
        actual = imports[slot] if isinstance(dest, str) else int(t.slots[slot], 16)
        require(actual == dest, "GOT target")
    off = t._offset(".rodata", 0x455730)
    require(t.data[off:off+16] == (3).to_bytes(16, "little"), "target stop value")
    require(int(t.slots[0x6445638+24], 16) == 0x2a238e0, "block receipt handler")
    callers = []
    for site, destination in [(0x2a241d9, 0x231d650), (0x2a24349, 0x2784a20), (0x2a24834, 0x29e6570)]:
        require(0x2a238e0 < site < t.fdes[0x2a238e0]["end"]-5, "handler extent")
        require(read(t, site, 5) == b"\xe8"+struct.pack("<i", destination-site-5), "direct call")
        callers.append(dict(site=site, destination=destination, call=read(t, site, 5).hex()))
    for parent, sites in [(0x294cfc0, [0x294d1e6, 0x294d303, 0x294d41f]),
                          (0x2a26d40, [0x2a276f0, 0x2a27a25, 0x2a27dda, 0x2a27e72,
                                       0x2a27f54, 0x2a28023, 0x2a28260])]:
        for site in sites:
            require(parent < site < t.fdes[parent]["end"]-5 and
                    read(t, site, 5) == b"\xe8"+struct.pack("<i", 0x29e3f40-site-5), "envelope call")
            callers.append(dict(parent=parent, site=site, destination=0x29e3f40))
    for parent, site, dest in [(0x294cfc0, 0x294d407, 0x29e6200), (0x29e6570, 0x29e65b0, 0x2311260),
                               (0x29e6570, 0x29e6640, 0x2311260)]:
        require(parent < site < t.fdes[parent]["end"]-5 and
                read(t, site, 5) == b"\xe8"+struct.pack("<i", dest-site-5), "receipt cleanup")
        callers.append(dict(parent=parent, site=site, destination=dest))
    return callers


def bindings(t, refs, start=None):
    fields = []
    for offset, kind, addend, symbol in refs:
        if kind == 2 and start in TABLES:
            va, = [v for prefix, v in zip((".rodata._", ".rodata..", ".data.rel.ro."), TABLES[start])
                   if symbol.startswith(prefix)]
        elif symbol == "_rjem_malloc":
            va = 0x64df480
        else:
            va, = [v for fragment, v in COMMON.items() if fragment in symbol]
        require(addend == -4 and kind == (9 if va in GOT else 2 if va == 0x455730 or va in TABLES.get(start, ()) else 4), "relocation type")
        require(va in GOT or va in t.fdes or va in TABLES.get(start, ()) or va in (0x63f0a50, 0x455730), "direct callee")
        fields.append(dict(offset=offset, kind=kind, addend=addend, symbol=symbol,
                           reference=va, destination=GOT.get(va, va)))
    return fields


def place(start, body, fields):
    placed = bytearray(body)
    for field in fields:
        off = field["offset"]
        struct.pack_into("<i", placed, off, field["reference"] + field["addend"] - start - off)
    return bytes(placed)


def compare(t):
    paths, negative = build(False), build(True)
    separate = build(True, t, 0x29e6200)
    require(len(separate) != t.frame(0x29e6200)["range"], "out of line receipt drop")
    controls = {"0x29e6200": dict(length=len(separate), source_sha256=digest(separate))}
    tables = {}
    for addr in TABLES:
        extra, tables[addr] = build(False, t, addr)
        paths.update(extra)
    require(len(paths[0x27785d0][1]) != len(paths[0x29e3f40][1]), "envelope extent control")
    for start in sorted(NEW.keys() - TABLES.keys()):
        _, code, refs, _ = negative[start]
        body = read(t, start, t.fdes[start]["end"]-start)
        control = dict(length=len(code), source_sha256=digest(code))
        if len(code) == len(body):
            result = batch6.compare(code, body, bindings(t, refs))
            require(not result["relocation_qualified"], "layout change accepted")
            control["comparison"] = result
        controls[hex(start)] = control
    rows, blob, offsets = [], bytearray(), {}
    for start, key in CASES.items():
        name, code, refs, frame = paths[start]
        target = t.frame(start)
        end = t.fdes[start]["end"]
        body = read(t, start, end-start)
        fields = bindings(t, refs, start)
        stats = plain.measure(code, body, fields)
        require(place(start, code, fields) == body, f"{key} placement")
        mode = unwind.cause(frame, target)
        require(mode in ("equal", "padding") and frame["sites"] == target["sites"]
                and frame["filters"] == target["filters"] and frame["range"] == len(code), "unwind")
        same = [a for a, rec in t.fdes.items() if rec["end"]-a == len(code)]
        matches = sorted(a for a in same if batch6.compare(code, read(t, a, len(code)),
                                                            fields)["relocation_qualified"])
        require(start in matches and (start not in NEW or start == 0x29e3f40 or matches == [start]), "extent candidates")
        plain.rejected(code[:-1], body, fields)
        plain.rejected(bytes([code[0]^1])+code[1:], body, fields)
        plain.rejected(code, body, fields[1:])
        wrong = [dict(fields[0], reference=fields[0]["reference"]+1), *fields[1:]]
        require(place(start, code, wrong) != body, "changed destination")
        if code not in offsets:
            offsets[code] = len(blob)
            blob.extend(code)
        rows.append(dict(start=start, end=end, method=key, units=1 if start == 0x29e3f40 else 8 if start in (0x29e6200, 0x2311260, 0x230bfa0) else 16,
                         symbol=name, table=tables.get(start),
                         fde=t.fdes[start], source_offset=offsets[code], source_body_sha256=digest(code),
                         target_body_sha256=digest(body), placed_sha256=digest(place(start, code, fields)),
                         relocations=fields, unwind=mode, sites=target["sites"],
                         cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(),
                         lsda=(target["lsda"] or b"").hex(), filters=target["filters"],
                         equal_length=len(same), matches=matches, comparison=stats))
    return rows, bytes(blob), controls


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    windows = []
    current = registry.load()["windows"]
    for i, row in enumerate(rows):
        if row["start"] not in NEW:
            continue
        a, end = row["start"], row["end"]
        ident = f"node115-i3922-receipt-projection-{a:x}"
        for w in current:
            if w["target"] == "node115" and w["start"] < end and a < w["end"]:
                require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                        f"overlap {w['id']}")
        windows.append(dict(id=ident, component="evm-rpc", target="node115", start=a, end=end,
            dependency=NEW[a],
            label=f"RPC receipt {row['method']} ({a:#x})", target_body_sha256=row["target_body_sha256"],
            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                        body_sha256=row["source_body_sha256"]),
            source_kind=("Rust drop glue for nested ControlFlow over alloy-rpc-types-eth TransactionReceipt"
                         if a == 0x29e6200 else "Rust drop glue for alloy-consensus EthereumTxEnvelope<TxEip4844>"
                         if a == 0x29e3f40 else "Rust Result collection over zipped inputs with opaque mapper"),
            boundary_basis="Full FDE, receipt poll xrefs, call bindings and LSDA in rebuild.py",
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
    callers = roots(target)
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, "Linux node #115", SHA, compiler)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS/"Cargo.toml", "--target-dir", CACHE, "-j4"],
                   check=True)
    rows, blob, controls = compare(target)
    require((rows, blob, controls) == compare(target), "second build")
    for r in rows:
        print("new" if r["start"] in NEW else "prior", hex(r["start"]), hex(r["end"]), r["method"],
              r["end"]-r["start"], r["comparison"]["raw_equal_bytes"],
              r["comparison"]["equal_non_relocation_bytes"], len(r["relocations"]), r["unwind"],
              len(r["sites"] or ()), len(r["matches"]), "of", r["equal_length"])
    totals = batch6.summarize([r["comparison"] for r in rows if r["start"] in NEW])
    print(totals)
    print("two builds agree", len(blob), digest(blob))
    print("separate receipt drop or changed captures and log offset", {a: v["length"] for a, v in controls.items()})
    print("rejected short body, opcode, omitted field and wrong destination for each FDE")
    doc = dict(packet=HERE.name, target_sha256=SHA, component="evm-rpc", issue=3922, compiler=compiler,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               new_starts=sorted(NEW), totals=totals, records=rows, callers=callers, controls=controls)
    raw = (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, "packet drift")
    if args.register:
        register(rows)


if __name__ == "__main__":
    main()
