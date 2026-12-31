"""Static #3922 forwarder cancellation comparison. MIT."""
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
VENDOR = ROOT / "src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/lib.rs"
spec = importlib.util.spec_from_file_location(
    "polls", HERE.parent / "RE-011-node115-evm-rpc-identity-batch-7/verify.py")
polls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(polls)
require, digest = polls.require, polls.digest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SEND, BODY = 0x174DAD0, 0x174DBA0, 0x174DC60
WINDOWS = {START: (0x174DB7E, 0x19CD98, 5), SEND: (0x174DC5A, 0x19CDBC, 5),
           BODY: (0x174DCF2, 0x19CDD0, 4)}
# Expected edges are comparison inputs only. Nothing here enters rustc.
EDGES = {"Timeout$LT$core..pin..Pin": (4, 0x174F7F0),
         "Timeout$LT$hyper..body..to_bytes": (4, 0x174D8D0),
         "_rjem_sdallocx": (9, 0x64DF4A0),
         "Exchange$u20$as": (4, 0x174F420), "JsonValue$u20$as": (4, 0x174E3C0),
         "_Unwind_Resume": (4, 0x63F0A50), "panic_in_cleanup": (9, 0x64DF4C0)}


def check_vtable(obj, name):
    """Match the compiler's anonymous vtable by its drop and poll relocations."""
    elf = polls.ELFFile(io.BytesIO(obj))
    symbols = elf.get_section_by_name(".symtab")
    for section in elf.iter_sections():
        if not section.name.startswith(".rela.data.rel.ro."):
            continue
        targets = {}
        for r in section.iter_relocations():
            if r["r_info_type"] == 1 and r["r_addend"] == 0:
                symbol = symbols.get_symbol(r["r_info_sym"])
                targets[r["r_offset"]] = symbol.name or elf.get_section(symbol["st_shndx"]).name
        if targets.get(0, "").removeprefix(".text.") == name:
            data = elf.get_section(section["sh_info"]).data()
            require(len(data) == 32 and struct.unpack_from("<QQ", data, 8) == (0x3C8, 8),
                    "compiled frame size or alignment")
            require("Forwarder20send_raw_transaction28" in targets[24], "compiled poll slot")
            return
    raise ValueError("no send vtable")


def compile_model(src, check_layout=False):
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes"]
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "send.rs").write_text(src)
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=bytes", "--cfg", 'feature="std"',
                               str(VENDOR), "-o", "libbytes.rlib"], cwd=tmp, check=True)
        subprocess.run(rust + ["--crate-type=bin", "-C", "codegen-units=1", "--extern",
                               "bytes=libbytes.rlib", "--emit=obj", "send.rs"], cwd=tmp, check=True)
        obj = (tmp / "send.o").read_bytes()
    (name, body), = [(names[0], code) for names, code, _ in polls.object_functions(obj)
                     if "drop_in_place" in names[0] and "send_raw_transaction" in names[0]]
    if check_layout:
        check_vtable(obj, name)
    return extract(obj, name, body)


def extract(obj, name, body):
    elf = polls.ELFFile(io.BytesIO(obj))
    lsda = elf.get_section_by_name(".gcc_except_table." + name).data()
    rels = [dict(offset=o, width=4, type=k, addend=a, symbol=s)
            for o, k, a, s in polls.references(obj, name)]
    return body, rels, polls.call_sites(lsda, 0)


def compile_timeouts(src, deps, thin=True, inline=True):
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
            "--crate-type=bin", "--crate-name=timeout", "-L", f"dependency={deps}"]
    for dep in ["hyper", "tokio", "tikv_jemallocator"]:
        lib, = deps.glob(f"lib{dep}-*.rlib")
        rust.extend(["--extern", f"{dep}={lib}"])
    if inline:
        rust.extend(["-C", "llvm-args=-inline-cold-callsite-threshold=250"])
    if thin:
        rust.extend(["-C", "codegen-units=16", "-C", "lto=thin", "-C", "save-temps"])
    else:
        rust.extend(["-C", "codegen-units=1", "--emit=obj"])
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "timeout.rs").write_text(src)
        subprocess.run(rust + ["timeout.rs"], cwd=tmp, check=True)
        found = {}
        for path in tmp.glob("timeout.timeout*.rcgu.o" if thin else "timeout.o"):
            obj = path.read_bytes()
            for names, code, _ in polls.object_functions(obj):
                name = names[0]
                if "drop_in_place$LT$timeout..timed$LT$" in name:
                    va = BODY if "to_bytes" in name else SEND
                    require(va not in found, "duplicate timed drop")
                    found[va] = extract(obj, name, code)
        require(set(found) == {BODY, SEND}, "missing timed drop")
        return found


def rebuild():
    source = (HERE / "send.rs").read_text()
    models = {START: compile_model(source, check_layout=True)}
    variants = {
        "no pre-move exit": source.replace("if black_box(false) {\n                return;",
                                           "if false {\n                return;"),
        "short exchange": source.replace("; 102]", "; 101]"),
    }
    for label, variant in variants.items():
        require(variant != source, "variant no longer applies")
        other, _, _ = compile_model(variant)
        require(len(other) != len(models[START][0]), "accepted " + label)
        print(f"rejected {label} ({len(other)} B)")
    deps = ROOT / "work/i3922-cancel-deps"
    manifest = HERE.parent / "RE-011-i3922-forwarder-response-drops/harness/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q",
                    "--manifest-path", str(manifest), "--target-dir", str(deps)], check=True)
    src = (HERE / "timeout.rs").read_text()
    libs = deps / "release/deps"
    models.update(compile_timeouts(src, libs))
    noinline = compile_timeouts(src, libs, inline=False)[SEND][0]
    require(len(noinline) != len(models[SEND][0]), "default inlining accepted")
    print(f"rejected default cold inlining ({len(noinline)} B)")
    plain = compile_timeouts(src, libs, thin=False)[BODY][0]
    ref, rels, _ = models[BODY]
    diff = polls.batch6.compare(plain, ref, rels)["non_relocation_difference_offsets"]
    require(diff, "single CGU without ThinLTO accepted")
    print(f"rejected single CGU without ThinLTO ({len(plain)} B), non-relocation offsets {diff}")
    return models


def compare(start, body, target, rels):
    result = polls.measure(body, target, rels)
    require(not result["non_relocation_difference_offsets"], "non-relocation diff")
    symbols, destinations = {}, {}
    for r in rels:
        sym, off = r["symbol"], r["offset"]
        (kind, expected), = [pair for key, pair in EDGES.items() if key in sym]
        require((r["type"], r["width"], r["addend"]) == (kind, 4, -4), "relocation form")
        require(body[off:off+4] == bytes(4), "nonempty compiler slot")
        dest = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(dest == expected, f"wrong call target at +{off:#x}")
        require(symbols.setdefault(sym, dest) == dest, "split symbol")
        require(destinations.setdefault(dest, sym) == sym, "merged destinations")
    require(len(symbols) == (4 if start == START else 3), "incomplete edges")
    return result, {s: hex(d) for s, d in symbols.items()}


def control(label, *args):
    try:
        compare(*args)
    except ValueError:
        print("rejected", label)
        return
    raise ValueError(f"{label} accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls also run by default")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "node digest")
    print(HERE.name, SHA)
    secs = polls.batch6.sections(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] <= va and va + size <= s["address"] + s["size"]
                and s["type"] != 8 and s["address"]]
        off = sec["offset"] + va - sec["address"]
        return raw[off:off+size]

    fdes = {f["start"]: f for f in polls.batch6.eh_frame_records(raw, secs)[1]
            if f["start"] in WINDOWS}
    for at, dest in [(0x16B466C, START), (0x174BCE8, 0x174F420), (0x174BCF9, 0x174E3C0),
                     (0x174B5BE, SEND), (0x174B748, BODY)]:
        opcode, disp = struct.unpack("<Bi", read(at, 5))
        require(opcode == 0xe8 and at + 5 + disp == dest, "caller")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    got = {a: d for a, k, d in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
           if k == 8 and a in (0x64DF4C0, 0x64DF4A0, 0x640E940, 0x640E958)}
    lea = read(0x16B408F, 7)
    require(lea[:3] == b"\x48\x8d\x05" and
            0x16B4096 + struct.unpack("<i", lea[3:])[0] == 0x640E940, "request vtable")
    require((got.pop(0x640E940), got.pop(0x640E958)) == (START, 0x17480E0), "drop/poll slots")
    require(struct.unpack("<QQ", read(0x640E948, 16)) == (0x3C8, 8), "frame size or alignment")
    print("vtable 0x640e940: drop 0x174dad0, poll 0x17480e0, size 968, alignment 8")
    require(got == {0x64DF4C0: 0x1680CAB, 0x64DF4A0: 0x635DE30}, "cleanup GOT")
    records, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        models = rebuild()
    else:
        data = blob.read_bytes()
        models = {r["start"]: (data[r["source_offset"]:r["source_offset"] + r["size"]],
                               r["relocations"], r["call_sites"])
                  for r in json.loads(records.read_text())["records"]}
    rows, bodies, mapping = [], bytearray(), {}
    for start, (end, lsda, count) in WINDOWS.items():
        fde = fdes[start]
        require(fde["end"] == end and fde["lsda"] == lsda, "FDE or LSDA")
        target = read(start, end - start)
        sites = polls.call_sites(read(lsda, 128), 0)
        body, rels, compiled_sites = models[start]
        require(compiled_sites == sites, "landing pads")
        require(len(rels) == count, "relocation count")
        result, edges = compare(start, body, target, rels)
        for symbol, dest in edges.items():
            require(mapping.setdefault(symbol, dest) == dest, "inconsistent edge across frames")
        control("flipped opcode", start, bytes([body[0] ^ 1]) + body[1:], target, rels)
        control("truncated extent", start, body[:-1], target, rels)
        control("missing mask", start, body, target, rels[1:])
        swapped = [dict(r) for r in rels]
        swapped[0]["symbol"], swapped[1]["symbol"] = swapped[1]["symbol"], swapped[0]["symbol"]
        control("exchanged callees", start, body, target, swapped)
        rows.append(dict(start=start, end=end, target_body_sha256=digest(target),
                         source_body_sha256=digest(body), source_offset=len(bodies), size=len(body),
                         relocations=rels, destinations=edges, call_sites=sites, comparison=result))
        bodies.extend(body)
        print(f"PASS {start:#x}..{end:#x} {len(body)} B raw={result['raw_equal_bytes']} "
              f"non-reloc diffs=0 edges={len(rels)} destinations={len(edges)} LSDA rows={len(sites)}")
    require(len(mapping) == len(set(mapping.values())) == 7, "cross-frame bijection")
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA, records=rows)
    if args.write:
        blob.write_bytes(bodies)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    require(doc == json.loads(records.read_text()) and bodies == blob.read_bytes(), "packet drift")


if __name__ == "__main__":
    main()
