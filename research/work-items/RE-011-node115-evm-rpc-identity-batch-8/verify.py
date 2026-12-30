"""Rebuild the positional parameter readers and check every reference in node #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "batch7", HERE.parent / "RE-011-node115-evm-rpc-identity-batch-7/verify.py")
batch7 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch7)
batch6 = batch7.batch6
SHA, DEPS, MAIN = batch7.SHA, batch7.DEPS, batch7.MAIN
digest, require, object_functions = batch7.digest, batch7.require, batch7.object_functions
measure, rejected, references = batch7.measure, batch7.rejected, batch7.references
call_sites, ELFFile = batch7.call_sites, batch7.ELFFile

CRATE = ROOT / "src/evm-rpc/src"
NUMBER = ROOT / "src/node115-block-number-text/src/lib.rs"
INPUTS = [HERE / "harness.rs", HERE / "rpc.rs", CRATE / "param_sequence.rs", CRATE / "block_read.rs",
          NUMBER, DEPS / "Cargo.toml", DEPS / "Cargo.lock", DEPS / "support.rs",
          DEPS / "records.json",
          Path(batch6.__file__), Path(batch7.__file__)]
# name: address, value decoder
READERS = {
    "[u8; 20]": (0x2d0f8f0, 0x1d6b370),
    "[u8; 32]": (0x2d0fc60, 0x1d6b6b0),
    "bool": (0x2d0fff0, 0x1d6b530),
    "TransactionRequest": (0x2d10310, 0x1d6c480),
    "Index": (0x2d10750, 0x1d6c160),
    "BlockNumberOrTag": (0x2d10a60, 0x1d6b1f0),
}
# Registered method: the readers its poll calls. The types are its parameters.
CALLERS = {
    "eth_getTransactionByBlockNumberAndIndex": ("BlockNumberOrTag", "Index"),
    "eth_getTransactionByBlockHashAndIndex": ("[u8; 32]", "Index"),
    "eth_getBlockByNumber": ("BlockNumberOrTag", "bool"),
    "eth_getBlockByHash": ("[u8; 32]", "bool"),
    "eth_call": ("TransactionRequest",),
    "eth_estimateGas": ("TransactionRequest",),
}
ERRORS = {"JSON error": 0x2d10d80, "String": 0x2d10f30}
# Symbol fragment and the only address it may reach.
FIXED = {"_rjem_malloc": 0x64df480, "handle_error": 0x64df498, "_rjem_sdallocx": 0x64df4a0,
         "panic_in_cleanup": 0x64df4c0, "memcpy": 0x64df508, "slice_error_fail": 0x64df670,
         "unwrap_failed": 0x64df6a0, "3num3imp": 0x64df6c8, "format_inner": 0x64df6e8,
         "3fmt5write": 0x64df6f0, "rpc..JsonCode$u20$as": 0x64dfef0, "_Unwind_Resume": 0x63f0a50,
         "core..fmt..Debug$GT$3fmt": 0x24a77c0, "Rejection$GT$5owned": 0x25cd880,
         "trim_start_matches": 0x25fa840, "std..io..error..Error$GT$17h": 0x2df7230,
         "drop_in_place$LT$rpc..JsonError$GT$": 0x2df7bd0,
         "drop_in_place$LT$model..TransactionRequest$GT$": 0x2e00d50}
# Address of a constant and the start of its contents.
CONSTANTS = {0x441181: b":Invalid params. Expected one of '[', ']' or ',' but found \xc0\0",
             0x449418: b"\xc0\t at line \xc0\x08 column \xc0\0",
             0x455730: bytes([3] + [0] * 15), 0x6167a1: b"Invalid params",
             0x616dd3: b"a Display implementation returned an error unexpectedly"}
# Address and the size and alignment words of a vtable, or None for a source location.
DATA = {0x6450c98: None, 0x6450cb0: None, 0x6451310: None, 0x64512e0: (24, 8), 0x6451a00: (0, 1)}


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
        for src in INPUTS[:4]:
            # The harness supplies the number parser as a module of its own crate.
            text = src.read_text(encoding="utf-8")
            if src.name == "block_read.rs":
                text = text.replace("node115_block_number_text::", "crate::node115_block_number_text::")
            (path / src.name).write_text(text, encoding="utf-8")
        (path / "block_number.rs").write_text(NUMBER.read_text(encoding="utf-8"), encoding="utf-8")
        (path / "main.rs").write_text(MAIN, encoding="utf-8")
        for cmd in (["--crate-type=rlib", "--crate-name=rpc", "rpc.rs"],
                    ["--extern", "rpc=librpc.rlib", "--crate-type=rlib", "--crate-name=model", "harness.rs"],
                    ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model=libmodel.rlib",
                     "--crate-name=app", "-C", "lto=thin", "-C", "save-temps", "main.rs", "-o", "app"]):
            subprocess.run([*flags, *cmd], cwd=path, check=True)
        found = []
        for obj in sorted(path.glob("app.model*.rcgu.o")):
            data = obj.read_bytes()
            for names, code, _ in object_functions(data):
                name = names[0]
                if "rpc13ParamSequence4next17h" in name or "rpc14invalid_params17h" in name:
                    found.append((name, code, references(data, name), data))
        return found


def source_call_sites(data, name):
    table = ELFFile(io.BytesIO(data)).get_section_by_name(f".gcc_except_table.{name}")
    return call_sites(table.data(), 0) if table else None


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

    require(all(read(va, len(text)) == text for va, text in CONSTANTS.items()), "constants")
    require(all(struct.unpack("<QQ", read(va + 8, 16)) == words
                for va, words in DATA.items() if words), "vtable layouts")

    routes = {r["method"]: int(r["poll"], 16)
              for r in json.loads((DEPS / "records.json").read_text(encoding="utf-8"))["routes"] if r["tag"]}
    for method, labels in CALLERS.items():
        start = routes[method]
        body = read(start, fdes[start]["end"] - start)
        called = {label for label, (va, _) in READERS.items()
                  if any(body[i] == 0xe8 and start + i + 5 + struct.unpack_from("<i", body, i + 1)[0] == va
                         for i in range(len(body) - 4))}
        require(called >= set(labels) and not called & ({"bool", "Index", "TransactionRequest"} - set(labels)),
                f"{method} calls {called}")
    print("Reader types agree with the parameters of", len(CALLERS), "registered methods.")

    # A body is assigned by size, then proved by its bytes and references.
    sizes = {fdes[va]["end"] - va: (f"next::<{label}>", va) for label, (va, _) in READERS.items()}
    sizes |= {fdes[va]["end"] - va: (f"invalid_params::<{label}>", va) for label, va in ERRORS.items()}
    funcs = build()
    require(len(sizes) == 8 and {len(f[1]) for f in funcs} == set(sizes) and len(funcs) == 8,
            "function set")
    decoders = {row[0]: row[1] for row in READERS.values()}

    records, bodies, reached = [], bytearray(), {}
    for name, code, refs, obj in sorted(funcs, key=lambda f: sizes[len(f[1])][1]):
        label, start = sizes[len(code)]
        end = fdes[start]["end"]
        body = read(start, end - start)
        rels = [dict(offset=o, width=4, type=k, addend=a) for o, k, a, _ in refs]
        result = measure(code, body, rels)
        edges = []
        for offset, _, addend, symbol in sorted(refs):
            va = start + offset - addend + struct.unpack_from("<i", body, offset)[0]
            if ".data.rel.ro" in symbol:
                require(va in DATA, f"data {va:#x}")
            elif "anon." in symbol or ".LCPI" in symbol:
                require(va in CONSTANTS, f"constant {va:#x}")
            elif "Element$GT$10next_value" in symbol:
                require(va == decoders[start], f"decoder {va:#x}")
            elif "rpc14invalid_params" in symbol:
                require(va in ERRORS.values(), f"error constructor {va:#x}")
            else:
                want, = [w for fragment, w in FIXED.items() if fragment in symbol]
                require(va == want, f"{start:#x}+{offset:#x}: {symbol} reaches {va:#x}")
            # One symbol is one address in every body.
            require(reached.setdefault(symbol, va) == va, f"{symbol} has two addresses")
            edges.append(dict(offset=offset, symbol=symbol, target=hex(va)))
        for symbol, want in ((f[0], sizes[len(f[1])][1]) for f in funcs):
            require(reached.get(symbol, want) == want, "internal call")
        sites, lsda = source_call_sites(obj, name), fdes[start]["lsda"]
        require(sites is not None and sites == call_sites(read(lsda, 1024), 0), "unwind call sites")
        altered = code[:1] + bytes([code[1] ^ 1]) + code[2:]
        for changed, masks in [(altered, rels), (code[:-1], rels), (code, rels[1:])]:
            rejected(changed, body, masks)
        records.append(dict(name=name, label=f"parameter reader {label}", start=start, end=end,
                            fde=fdes[start], dependency="vendored-crates",
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(body), relocations=rels, references=edges,
                            call_sites=sites, comparison=result))
        bodies.extend(code)
        print(hex(start), label, len(code), "raw", result["raw_equal_bytes"], "qualified",
              result["relocation_qualified"], "edges", len(edges), "call sites", len(sites))
    require(len(set(reached.values())) == len(reached), "two symbols share an address")
    print("Changed bytes, short extents and missing relocations rejected for all bodies.")
    # Same source with another value type: equal prefix lengths must still differ.
    a, b = (next(r for r in records if r["start"] == va) for va in (0x2d0fff0, 0x2d10a60))
    size = a["end"] - a["start"]
    code = bytes(bodies[a["source_offset"]:a["source_offset"] + size])
    rejected(code, read(b["start"], size), a["relocations"])
    print("Reader of another value type rejected.")
    totals = batch6.summarize([r["comparison"] for r in records])
    print(totals)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                          for p in INPUTS}, totals=totals, records=records)
    for name, value in [("records.json", (json.dumps(doc, indent=1) + "\n").encode()),
                        ("bodies.bin", bytes(bodies))]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
