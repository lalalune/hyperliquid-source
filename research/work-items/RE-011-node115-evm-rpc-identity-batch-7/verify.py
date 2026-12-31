"""Rebuild six plain request polls and check every reference they make in node #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "batch6", HERE.parent / "RE-011-node115-evm-rpc-identity-batch-6/verify.py")
batch6 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch6)
SHA, DEPS, MAIN = batch6.SHA, batch6.DEPS, batch6.MAIN
digest, require, object_functions = batch6.digest, batch6.require, batch6.object_functions
measure, rejected, references = batch6.measure, batch6.rejected, batch6.references
ELFFile = batch6.ELFFile

CRATE = ROOT / "src/evm-rpc/src"
NUMBER = ROOT / "src/node115-block-number-text/src/lib.rs"
INPUTS = [HERE / "harness.rs", HERE / "rpc.rs", CRATE / "request_poll.rs", CRATE / "block_read.rs",
          CRATE / "block_query.rs", NUMBER, DEPS / "Cargo.toml", DEPS / "Cargo.lock",
          DEPS / "support.rs", DEPS / "records.json", Path(batch6.__file__)]
# method: source handler, argument, poll, object parser, decoder, encoder, frame drop, table, jump tables
METHODS = {
    "eth_getSystemTxsByBlockNumber": ("system_by_number", "number", 0x2d05000, 0x1d735d0, 0x2d10a60, 0x22d84e0, 0x29eb8e0, 0x6445750, 0x60fa88),
    "eth_getBlockTransactionCountByHash": ("count_by_hash", "hash", 0x2d03c50, 0x1d75110, 0x2d0fc60, 0x22d3e70, 0x29eb950, 0x6445788, 0x60fa48),
    "eth_getTransactionReceipt": ("receipt_by_hash", "hash", 0x2d09990, 0x1d73da0, 0x2d0fc60, 0x22d2a90, 0x29eb610, 0x64456e0, 0x60fb48),
    "eth_getBlockTransactionCountByNumber": ("count_by_number", "number", 0x2d0a2e0, 0x1d73b60, 0x2d10a60, 0x22d3e70, 0x29eb9c0, 0x64457c0, 0x60fb68),
    "eth_getTransactionByHash": ("transaction_by_hash", "hash", 0x2d0b590, 0x1d733a0, 0x2d0fc60, 0x22d5be0, 0x29eb5a0, 0x64456a8, 0x60fba8),
    "eth_getSystemTxsByBlockHash": ("system_by_hash", "hash", 0x2d0dfd0, 0x1d75000, 0x2d0fc60, 0x22d84e0, 0x29eb740, 0x6445718, 0x60fc08),
}
TYPES = {"number": b"BlockNumberOrTag", "hash": b"B256"}
# Symbol fragment and the only address it may reach.
FIXED = {"_rjem_malloc": 0x64df480, "handle_alloc_error": 0x64df490, "_rjem_sdallocx": 0x64df4a0,
         "panic_in_cleanup": 0x64df4c0, "memcpy": 0x64df508, "const_async_fn_resumed_panic": 0x64e1360,
         "log_fail_parse_as_object": 0x64e21a8, "Arc$LT$T$C$A$GT$9drop_slow": 0x64e6eb8,
         "_Unwind_Resume": 0x63f0a50, "invalid_params": 0x2d10d80,
         "RawTable$LT$T$C$A$GT$$u20$as$u20$core..clone": 0x2a0fa60,
         "drop_in_place$LT$core..pin..Pin$LT$alloc..boxed..Box$LT$dyn": 0x2dec8e0,
         "drop_in_place$LT$rpc..Id$GT$": 0x2df9080, "drop_in_place$LT$rpc..Extensions$GT$": 0x2df9330,
         "drop_in_place$LT$rpc..ErrorObject$GT$": 0x2dfc240}
LOCATIONS = [0x6450c08, 0x6452e68]
PENDING = 0x4566e0


def build():
    cache = ROOT / "work/regdeps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS / "Cargo.toml", "--target-dir", cache, "-j4"], check=True)
    deps = cache / "release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=16", "-L", f"dependency={deps}", "-L", ".",
             "--extern", f"support={cache}/release/libsupport.rlib"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for src in INPUTS[:5]:
            # The harness supplies the number parser as a module of its own crate.
            (path / src.name).write_text(src.read_text().replace(
                "node115_block_number_text::", "crate::node115_block_number_text::")
                if src.parent == CRATE else src.read_text())
        (path / "block_number.rs").write_text(NUMBER.read_text())
        (path / "main.rs").write_text(MAIN)
        for cmd in (["--crate-type=rlib", "--crate-name=rpc", "rpc.rs"],
                    ["--extern", "rpc=librpc.rlib", "--crate-type=rlib", "--crate-name=model", "harness.rs"],
                    ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model=libmodel.rlib",
                     "--crate-name=app", "-C", "lto=thin", "-C", "save-temps", "main.rs", "-o", "app"]):
            subprocess.run([*flags, *cmd], cwd=path, check=True)
        external = set()
        for obj in path.glob("app.rpc*.rcgu.o"):
            table = ELFFile(io.BytesIO(obj.read_bytes())).get_section_by_name(".symtab")
            external |= {s.name for s in table.iter_symbols() if s["st_shndx"] != "SHN_UNDEF"}
        found = {}
        for obj in sorted(path.glob("app.model*.rcgu.o")):
            data = obj.read_bytes()
            for names, code, _ in object_functions(data):
                name = names[0]
                if "request_poll5serve28" in name and "drop_in_place" not in name:
                    refs = references(data, name)
                    drop, = {s.split("Server..")[1].split("..")[0] for *_, s in refs
                             if "drop_in_place$LT$model..Server.." in s}
                    found[drop] = (name, code, refs, data)
        return found, external


def call_sites(data, at):
    """Call-site ranges and landing pads of one exception table."""
    def number(p):
        value = shift = 0
        while True:
            byte = data[p]
            p += 1
            value |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value, p
    require(data[at] == 255, "landing pad base")
    at += 1
    if data[at] != 255:
        _, at = number(at + 1)
    else:
        at += 1
    encoding = data[at]
    size, at = number(at + 1)
    end, rows = at + size, []
    while at < end:
        row = []
        for _ in range(3):
            if encoding == 1:
                value, at = number(at)
            else:
                require(encoding == 3, "call site encoding")
                value, at = struct.unpack_from("<I", data, at)[0], at + 4
            row.append(value)
        _, at = number(at)
        rows.append(row)
    return rows


def source_tables(data, name):
    """Function offsets selected by the jump tables, and the call-site table."""
    elf = ELFFile(io.BytesIO(data))
    symbols = elf.get_section_by_name(".symtab")
    offsets = {r["r_offset"]: r["r_addend"] for r in
               elf.get_section_by_name(f".rela.rodata.{name}").iter_relocations()}
    require(len(offsets) == 8, "jump table entries")
    jumps = [offsets[o] - o % 16 for o in sorted(offsets)]
    require(symbols is not None, "symbols")
    return jumps, call_sites(elf.get_section_by_name(f".gcc_except_table.{name}").data(), 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, compiler)
    sections = [s for s in batch6.sections(data) if s["address"]]
    fdes = {f["start"]: f for f in batch6.eh_frame_records(data)[1]}

    def read(va, size):
        s, = [s for s in sections if s["address"] <= va and va + size <= s["address"] + s["size"]]
        at = s["offset"] + va - s["address"]
        return data[at:at + size]

    # The method names come from the registration chain matched in batch 4.
    routes = {r["method"]: int(r["poll"], 16)
              for r in json.loads((DEPS / "records.json").read_text())["routes"] if r["tag"]}
    require(all(routes[m] == row[2] for m, row in METHODS.items()), "registered polls")
    funcs, external = build()
    require(set(funcs) == {m[0] for m in METHODS.values()}, "method set")

    def expected(method, name, symbol):
        handler, _, _, parser_va, decoder, encoder, drop, table, jump = METHODS[method]
        own = {"rpc10from_trait": parser_va, "rpc8Sequence4next": decoder,
               "MethodResponse8response": encoder, f"Server..{handler}..": drop}
        for fragment, va in own.items():
            if fragment in symbol:
                return va
        if f"model..{handler}..register.." in symbol:
            return 0x2df5910
        if "RawTable$LT$T$C$A$GT$$u20$as$u20$core..ops..drop" in symbol:
            return 0x2f19d90 if symbol in external else 0x2a030a0
        if symbol == ".rodata." + name:
            return jump
        if symbol.startswith("anon."):
            return table
        if "log_fail_parse17h" in symbol:
            return 0x64e21b0
        if "28panic_const_async_fn_resumed" in symbol:
            return 0x64e1368
        target, = [va for fragment, va in FIXED.items() if fragment in symbol]
        return target

    records, bodies = [], bytearray()
    for method, row in sorted(METHODS.items(), key=lambda item: item[1][2]):
        handler, argument, start = row[:3]
        name, code, refs, obj = funcs[handler]
        end = fdes[start]["end"]
        body = read(start, end - start)
        rels = [dict(offset=o, width=4, type=k, addend=a) for o, k, a, _ in refs]
        result = measure(code, body, rels)
        edges, jump_seen, names, locations = [], [], [], []
        for offset, _, addend, symbol in sorted(refs):
            va = start + offset - addend + struct.unpack_from("<i", body, offset)[0]
            if ".data.rel.ro" in symbol:
                locations.append(va)
            elif ".LCPI" in symbol:
                require(va == PENDING and read(va, 16) == bytes([4] + [0] * 15), "pending constant")
            elif "anon." in symbol and symbol.startswith("."):
                names.append(va)
            else:
                want = expected(method, name, symbol)
                if symbol == ".rodata." + name:
                    jump_seen.append(addend + 4)
                require(va == want, f"{start:#x}+{offset:#x}: {symbol} reaches {va:#x}, not {want:#x}")
            edges.append(dict(offset=offset, symbol=symbol, target=hex(va)))
        require(jump_seen == [0, 16], "jump table order")
        require(locations == [LOCATIONS[0]] * 2 + [LOCATIONS[1]] * 2, "panic locations")
        texts = [argument.encode(), TYPES[argument]]
        require([read(va, len(t)) for va, t in zip(names, texts, strict=True)] == texts, "argument text")
        jumps, sites = source_tables(obj, name)
        base = row[8]
        target = [t + struct.unpack("<i", read(t + 4 * i, 4))[0] - start
                  for t in (base, base + 16) for i in range(4)]
        require(jumps == target, f"jump tables {jumps} {target}")
        lsda = fdes[start]["lsda"]
        require(sites == call_sites(read(lsda, 1024), 0), "unwind call sites")
        # State tests and frame offsets are literal bytes, so an altered one must fail.
        for changed, masks in [(code[:9] + bytes([code[9] ^ 1]) + code[10:], rels),
                               (code[:-1], rels), (code, rels[1:])]:
            rejected(changed, body, masks)
        records.append(dict(name=name, method=method, label=f"{method} request poll", start=start,
                            end=end, fde=fdes[start], dependency=None,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(body), relocations=rels, references=edges,
                            jump_offsets=jumps, call_sites=sites, comparison=result))
        bodies.extend(code)
        print(hex(start), method, len(code), "raw", result["raw_equal_bytes"], "qualified",
              result["relocation_qualified"], "edges", len(edges), "call sites", len(sites))
    print("Changed bytes, short extents and missing relocations rejected for all bodies.")
    # The two number polls have one size and differ in their reply layout.
    by = {r["method"]: r for r in records}
    a, b = by["eth_getSystemTxsByBlockNumber"], by["eth_getBlockTransactionCountByNumber"]
    require(a["end"] - a["start"] == b["end"] - b["start"], "control sizes")
    code = bodies[a["source_offset"]:a["source_offset"] + a["end"] - a["start"]]
    rejected(bytes(code), read(b["start"], b["end"] - b["start"]), a["relocations"])
    print("Exchanged poll of equal size rejected.")
    totals = batch6.summarize([r["comparison"] for r in records])
    print(totals)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                          for p in INPUTS}, totals=totals, records=records)
    for name, value in [("records.json", (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bytes(bodies))]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
