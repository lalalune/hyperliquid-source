"""Static #3922 callback and request-frame comparison for node 115. MIT."""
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
B4, B7, B10 = [HERE.parent / f"RE-011-node115-evm-rpc-identity-batch-{n}" for n in (4, 7, 10)]
spec = importlib.util.spec_from_file_location("polls", B7 / "verify.py")
polls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(polls)
require, digest = polls.require, polls.digest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REQUEST_POLL = ROOT / "src/evm-rpc/src/request_poll.rs"
BYTES_SRC = ROOT / "src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs"
# VA -> compiler symbol fragment, extent, number of relocations
WINDOWS = {
    0x16B3D20: ("model_fwd8callback28_", 171, 7),
    0x16B60B0: ("FnOnce40call_once", 229, 10),
    0x16B85B0: ("drop_in_place$LT$model_fwd..send_raw_tx..register", 311, 8),
    0x16BA1B0: ("drop_in_place$LT$model_fwd..callback", 16, 1),
    0x16BA380: ("drop_in_place$LT$model_fwd..request_poll..serve", 296, 14),
}
POLL = 0x16B3DD0
TABLES = {
    0x6409120: [0x16BA1B0, 8, 8, 0x16B60B0, 0x16B3D20, 0x16B3D20],
    0x6409150: [0x16BA380, 136, 8, POLL],
}
GOT = {0x64DF480: 0x6355830, 0x64DF490: 0x141E251, 0x64DF4A0: 0x635DE30,
       0x64DF4C0: 0x1680CAB, 0x64E21A0: 0x16BC1A0}
HELPERS = {
    "_rjem_malloc": (9, 0x64DF480), "_rjem_sdallocx": (9, 0x64DF4A0),
    "memcpy": (9, 0x64DF508), "drop_slow": (9, 0x64E21A0),
    "panic_in_cleanup": (9, 0x64DF4C0), "handle_alloc_error": (9, 0x64DF490),
    "_Unwind_Resume": (4, 0x63F0A50), "hashbrown..raw..RawTable": (4, 0x16D4DB0),
    "rpc..Extensions$GT$": (4, 0x16B9880), "rpc..Id$GT$": (4, 0x16B9760),
}


# Same crate boundaries and compiler options as the Batch 10 poll.
def compile_model(src):
    cache = ROOT / "work/regdeps"
    subprocess.run(
        ["cargo", "+1.95.0", "build", "-q", "--release", "--lib", "--offline", "--locked",
         "--manifest-path", str(B4 / "Cargo.toml"), "--target-dir", str(cache), "-j4"],
        check=True,
    )
    deps = cache / "release/deps"
    (alloc,) = deps.glob("libtikv_jemallocator-*.rlib")
    flags = [
        "rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
        "-C", "codegen-units=16", "-L", f"dependency={deps}", "-L", ".",
        "--extern", f"support={cache}/release/libsupport.rlib",
    ]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        tmp = Path(td)
        (tmp / "rpc.rs").write_text((B7 / "rpc.rs").read_text(encoding="utf-8"), encoding="utf-8")
        (tmp / "request_poll.rs").write_text(REQUEST_POLL.read_text(encoding="utf-8"), encoding="utf-8")
        (tmp / "harness.rs").write_text(src, encoding="utf-8")
        (tmp / "main.rs").write_text((B10 / "main.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(
            ["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=bytes",
             "--cfg", "feature=\"std\"", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16",
             str(BYTES_SRC), "-o", str(tmp / "libbytes.rlib")],
            check=True,
        )
        for cmd in (
            ["--crate-type=rlib", "--crate-name=rpc", "rpc.rs"],
            ["--extern", "rpc=librpc.rlib", "--extern", "bytes=libbytes.rlib",
             "--crate-type=rlib", "--crate-name=model_fwd", "harness.rs"],
            ["--extern", f"tikv_jemallocator={alloc}", "--extern", "model_fwd=libmodel_fwd.rlib",
             "--crate-name=app_fwd", "-C", "lto=thin", "-C", "save-temps", "main.rs", "-o", "app_fwd"],
        ):
            subprocess.run([*flags, *cmd], cwd=tmp, check=True)
        return [f.read_bytes() for f in sorted(tmp.glob("app_fwd.model_fwd*.rcgu.o"))]


def functions(objects):
    out = {}
    patterns = {va: w[0] for va, w in WINDOWS.items()}
    patterns[POLL] = "model_fwd12request_poll5serve28_"
    for obj in objects:
        for names, body, _ in polls.object_functions(obj):
            for va, fragment in patterns.items():
                if fragment in names[0]:
                    require(va not in out, "ambiguous symbol")
                    out[va] = (names[0], body, obj)
    require(out.keys() == patterns.keys(), "missing callback symbols")
    return out


def source_tables(objects, names):
    # Compare every static word and bind each pointer by the actual object symbol.
    tables = {}
    for obj in objects:
        elf = polls.ELFFile(io.BytesIO(obj))
        syms = elf.get_section_by_name(".symtab")
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rela.data.rel.ro."):
                continue
            slots = {}
            for r in sec.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                name = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
                slots[r["r_offset"]] = (name, r["r_addend"], r["r_info_type"])
            for va, words in TABLES.items():
                if slots.get(0, (None,))[0] != names[words[0]]:
                    continue
                section = elf.get_section(sec["sh_info"])
                data = section.data()
                fields = {i*8: (names[v], 0, 1) for i, v in enumerate(words) if v in names}
                require(slots == fields and va not in tables, "vtable relocation")
                require(data == b"".join(struct.pack("<Q", 0 if v in names else v) for v in words),
                        "vtable bytes")
                tables[va] = section.name.removeprefix(".data.rel.ro.")
    require(tables.keys() == TABLES.keys(), "missing vtable")
    return tables


def rebuild():
    base, entry = (B10 / "harness.rs").read_text(encoding="utf-8").split("pub fn entry()")
    require("send_raw_tx::register as Register" in entry, "Batch 10 entry")
    src = base + (HERE / "callback.rs").read_text(encoding="utf-8")
    objects = compile_model(src)
    funcs = functions(objects)
    names = {va: f[0] for va, f in funcs.items()}
    tables = source_tables(objects, names)
    require(funcs[POLL][1] == (B10 / "bodies.bin").read_bytes(), "poll changed")
    rows = []
    for va in WINDOWS:
        name, body, obj = funcs[va]
        lsda = polls.ELFFile(io.BytesIO(obj)).get_section_by_name(".gcc_except_table." + name)
        sites = polls.call_sites(lsda.data(), 0) if lsda else []
        rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
                for o, k, a, s in polls.references(obj, name)]
        rows.append((body, rels, sites))
    extra = src.replace("    Arc::new(move", "    let extra = server.clone();\n    Arc::new(move").replace(
        "        send_raw_tx::register", "        black_box(&extra);\n        send_raw_tx::register")
    saved = src.replace("let res = Api::", "let saved = server.clone();\n                let res = Api::").replace(
        "Reply::into_payload(res)", "drop(saved);\n                Reply::into_payload(res)")
    for label, variant, changed in [
        ("two captured Arcs", extra, [0x16B3D20, 0x16B60B0, 0x16BA1B0]),
        ("extra Arc across await", saved, [0x16B85B0, 0x16BA380]),
    ]:
        other = functions(compile_model(variant))
        for va in changed:
            candidate = other[va][1]
            rels = rows[list(WINDOWS).index(va)][1]
            require(len(candidate) != WINDOWS[va][1] or
                    not polls.batch6.compare(candidate, funcs[va][1], rels)["relocation_qualified"],
                    "variant accepted")
            print(f"rejected {label} at {va:#x} ({len(candidate)} B)")
    return names, tables, rows


def target_tables(read, dynamic):
    for va, words in TABLES.items():
        for i, expected in enumerate(words):
            at = va + i * 8
            if i in (1, 2):
                require(at not in dynamic and read(at, 8) == struct.pack("<Q", expected), "layout")
            else:
                require(dynamic.get(at) == expected, "vtable target")


def compare(va, body, target, rels, names, tables):
    _, size, count = WINDOWS[va]
    require(len(body) == len(target) == size and len(rels) == count, "extent or masks")
    result = polls.measure(body, target, rels)
    bound = {names[a]: (4, a) for a in (0x16B85B0, 0x16BA380)}
    bound[tables[0x6409150]] = (2, 0x6409150)
    edges = {}
    for rel in rels:
        sym, off = rel["symbol"], rel["offset"]
        require(rel["width"] == 4 and rel["addend"] == -4 and body[off:off+4] == bytes(4),
                "not an unplaced disp32")
        if sym in bound:
            kind, expected = bound[sym]
        else:
            (kind, expected), = [pair for key, pair in HELPERS.items() if key in sym]
        dest = va + off + 4 + struct.unpack_from("<i", target, off)[0]
        require((rel["type"], dest) == (kind, expected), "wrong destination")
        require(edges.setdefault(sym, dest) == dest, "split destination")
    require(len(set(edges.values())) == len(edges), "aliased destinations")
    return result, edges


def reject(label, fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError(f"accepted {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls run in every mode")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "wrong target")
    print(HERE.name, SHA)
    secs = polls.batch6.sections(raw)
    fdes = {f["start"]: f for f in polls.batch6.eh_frame_records(raw, secs)[1]}

    def read(va, size):
        s, = [s for s in secs if s["address"] and s["type"] != 8
              and s["address"] <= va and va + size <= s["address"] + s["size"]]
        off = va - s["address"] + s["offset"]
        return raw[off:off+size]

    elf = polls.ELFFile(io.BytesIO(raw))
    rela = elf.get_section_by_name(".rela.dyn").data()
    dynamic = {a: d for a, k, d in struct.iter_unpack("<QQq", rela) if k == 8}
    require(all(dynamic.get(a) == v for a, v in GOT.items()), "GOT bindings")
    sym, = [k >> 32 for a, k, d in struct.iter_unpack("<QQq", rela)
            if a == 0x64DF508 and k & 0xFFFFFFFF == 6 and d == 0]
    require(elf.get_section_by_name(".dynsym").get_symbol(sym).name == "memcpy", "memcpy import")
    target_tables(read, dynamic)
    wrong = dynamic.copy()
    wrong[0x6409168], wrong[0x6409150] = wrong[0x6409150], wrong[0x6409168]
    reject("swapped poll and destructor", target_tables, read, wrong)

    # Method registration, name and callback descriptor loads, then handler cleanup.
    for va, prefix, dest in [(0x1751305, b"\xe8", 0x16B3C40), (0x17512F3, b"\x48\x8d\x15", 0x4806E7),
                             (0x16B3CA8, b"\x48\x8d\x05", 0x6409120),
                             (0x16B4280, b"\xe8", 0x16B85B0), (0x16B46CF, b"\xe8", 0x16B85B0)]:
        at = va + len(prefix)
        require(read(va, len(prefix)) == prefix and
                at + 4 + struct.unpack("<i", read(at, 4))[0] == dest, "registration chain")
    require(read(0x4806E7, 22) == b"eth_sendRawTransaction", "method")
    require(digest(read(POLL, fdes[POLL]["end"] - POLL)) ==
            json.loads((B10 / "records.json").read_bytes())["records"][0]["target_body_sha256"],
            "registered request poll")
    packet, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        names, tables, rows = rebuild()
    else:
        saved = json.loads(packet.read_bytes())
        names = {int(k): v for k, v in saved["symbols"].items()}
        tables = {int(k): v for k, v in saved["tables"].items()}
        data = blob.read_bytes()
        rows = [(data[r["source_offset"]:r["source_offset"]+r["size"]], r["relocations"], r["call_sites"])
                for r in saved["records"]]
    require(all(fragment in names[va] for va, (fragment, _, _) in WINDOWS.items()), "window symbols")
    require("model_fwd12request_poll5serve28_" in names[POLL], "poll symbol")
    records, bodies, mapping = [], b"", {}
    for va, (body, rels, sites) in zip(WINDOWS, rows, strict=True):
        frame = fdes[va]
        end = frame["end"]
        target = read(va, end - va)
        lsda = frame["lsda"]
        require(sites == (polls.call_sites(read(lsda, 256), 0) if lsda else []), "landing pads")
        result, edges = compare(va, body, target, rels, names, tables)
        for key, value in edges.items():
            require(mapping.setdefault(key, value) == value, "split symbol across functions")
        bad = bytearray(target)
        bad[rels[0]["offset"]] ^= 1
        require(polls.measure(body, bad, rels)["relocation_qualified"], "control must pass mask")
        for label, src, dst in [("opcode", bytes([body[0] ^ 1]) + body[1:], target),
                                ("extent", body[:-1], target), ("destination", body, bad)]:
            reject(label, compare, va, src, dst, rels, names, tables)
        records.append(dict(start=va, end=end, size=len(body), source_offset=len(bodies),
                            source_body_sha256=digest(body), target_body_sha256=digest(target),
                            relocations=rels, destinations=edges, comparison=result, lsda=lsda, call_sites=sites))
        bodies += body
        print(f"{va:#x}..{end:#x} {len(body)} B raw={result['raw_equal_bytes']} "
              f"relocations={len(rels)} LSDA={len(sites)}")
    require(len(mapping) == len(set(mapping.values())), "global destination aliases")
    inputs = [B4 / "Cargo.toml", B4 / "Cargo.lock", B4 / "support.rs", B7 / "rpc.rs",
              B10 / "harness.rs", B10 / "main.rs", B10 / "bodies.bin", REQUEST_POLL,
              BYTES_SRC, HERE / "callback.rs"]
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in inputs},
               symbols={str(k): v for k, v in names.items()}, tables={str(k): v for k, v in tables.items()},
               records=records)
    if args.write:
        packet.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        blob.write_bytes(bodies)
    require(doc == json.loads(packet.read_bytes()) and bodies == blob.read_bytes(), "packet drift")
    print(f"PASS {len(bodies)} B, {len(mapping)} distinct destinations, 0 non-relocation diffs, "
          "2 vtables, 16 corruptions rejected")


if __name__ == "__main__":
    main()
