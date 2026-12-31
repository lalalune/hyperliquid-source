"""Static #3922 exchange cancellation replay. MIT."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "cancel", HERE.parent / "RE-011-i3922-send-raw-cancel/verify.py")
cancel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cancel)
polls = cancel.polls
require, digest = polls.require, polls.digest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, LSDA = 0x174F420, 0x174F7A8, 0x19D174
MAPS = {0x16A: 0x16F52A0, 0x1C2: 0x16F5650}
FIXED = {
    "exchange..Request$u20$as": (4, 0x174F8E0),
    "Timeout$LT$hyper..body..to_bytes": (4, 0x174D8D0),
    "http..response..Response$LT$hyper": (4, 0x174F040),
    "http..method..Method": (4, 0x174DDF0),
    "btree..map..BTreeMap": (4, 0x16FCA20),
    "panic_in_cleanup": (9, 0x64DF4C0),
    "_Unwind_Resume": (4, 0x63F0A50),
    "_rjem_sdallocx": (9, 0x64DF4A0),
}


def node_length_offset(code):
    # The two IntoIter instantiations have the same generic name and
    # different node layouts. Recover the length field from instructions.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    offsets = {op.mem.disp for ins in md.disasm(code, 0) if ins.mnemonic == "movzx"
               for op in ins.operands if op.type == capstone.CS_OP_MEM and op.size == 2
               and op.mem.base == capstone.x86.X86_REG_RDI and op.mem.disp in MAPS}
    require(len(offsets) == 1, "ambiguous iterator node type")
    return offsets.pop()


def build(src, deps, crate="exchange"):
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", f"--crate-name={crate}",
           "-C", "codegen-units=16", "-C", "lto=thin", "-C", "save-temps",
           "-L", f"dependency={deps}", "-O", "-C", "overflow-checks=yes"]
    for dep in ["hyper", "tokio", "tikv_jemallocator"]:
        lib, = deps.glob(f"lib{dep}-*.rlib")
        cmd.extend(["--extern", f"{dep}={lib}"])
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / f"{crate}.rs").write_text(src)
        subprocess.run(cmd + [f"{crate}.rs"], cwd=tmp, check=True)
        functions = {}
        for file in tmp.glob(f"{crate}.{crate}*.rcgu.o"):
            obj = file.read_bytes()
            for names, code, _ in polls.object_functions(obj):
                for name in names:
                    if "dying_next" in name or f"drop_in_place$LT${crate}..{crate}.." in name:
                        require(name not in functions, "duplicate definition")
                        functions[name] = (obj, code)
        name, = [n for n in functions if "drop_in_place" in n]
        obj, body = functions[name]
        return cancel.extract(obj, name, body), functions


def dependencies():
    cache = ROOT / "work/i3922-cancel-deps"
    manifest = HERE.parent / "RE-011-i3922-forwarder-response-drops/harness/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q",
                    "--manifest-path", str(manifest), "--target-dir", str(cache)], check=True)
    return cache / "release/deps"


def build_model(src, deps, crate):
    model, functions = build(src, deps, crate)
    body, rels, _ = model
    offsets = {r["symbol"]: node_length_offset(functions[r["symbol"]][1])
               for r in rels if "dying_next" in r["symbol"]}
    require(len(offsets) == 2 and set(offsets.values()) == set(MAPS), "iterator bodies")
    for sym, off in offsets.items():
        print(f"iterator {sym} {len(functions[sym][1])} B node length +{off:#x}")
    return model, offsets


def rebuild():
    src = (HERE / "exchange.rs").read_text()
    deps = dependencies()
    model, offsets = build_model(src, deps, "exchange")
    body = model[0]
    prepare = src[src.index("    if let Some(map) = params"):src.index("    black_box((method, body));")]
    variants = {
        "no iteration": src.replace(prepare, "    black_box((params, headers));\n"),
        "inline loops in async body": src.replace("fn prepare(", "#[allow(dead_code)]\nfn prepare(").replace("    prepare(params, method, headers, body);",
                                                 prepare + "    black_box((method, body));"),
    }
    for label, other in variants.items():
        require(src != other, "stale source variant")
        (candidate, _, _), _ = build(other, deps)
        require(len(candidate) != len(body), "variant extent " + label)
        print(f"rejected {label} ({len(candidate)} B)")
    return *model, offsets


def compare(body, target, rels, offsets, *, start=START, end=END, count=21, fixed=FIXED):
    require(len(body) == len(target) == end - start and len(rels) == count, "extent or masks")
    result = polls.measure(body, target, rels)
    mapping = {}
    for r in rels:
        sym, off = r["symbol"], r["offset"]
        if "dying_next" in sym:
            kind, dest = 4, MAPS[offsets[sym]]
        else:
            matches = [pair for key, pair in fixed.items() if key in sym]
            require(len(matches) == 1, "unknown symbol")
            kind, dest = matches[0]
        require((r["type"], r["width"], r["addend"]) == (kind, 4, -4), "relocation form")
        require(body[off:off+4] == bytes(4), "placed operand")
        actual = start + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(actual == dest, "destination")
        require(mapping.setdefault(sym, hex(actual)) == hex(actual), "split symbol")
    require(len(mapping) == len(set(mapping.values())) == len(fixed) + len(MAPS), "destination collision")
    return result, mapping


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="controls run in every mode")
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

    fdes = {f["start"]: f for f in polls.batch6.eh_frame_records(raw, secs)[1]}
    require((fdes[START]["end"], fdes[START]["lsda"]) == (END, LSDA), "frame")
    for off, dest in MAPS.items():
        size = fdes[dest]["end"] - dest
        require(size == 938 and node_length_offset(read(dest, size)) == off, "target iterator")
    for call, dest in [(0x174A995, START), (0x174BCE8, START), (0x174A397, 0x174F8E0),
                       (0x174A97F, 0x174F040), (0x174A7A8, 0x174D8D0)]:
        opcode, delta = struct.unpack("<Bi", read(call, 5))
        require(opcode == 0xE8 and call + 5 + delta == dest, "forwarder reference")
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    got = {a: d for a, k, d in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
           if k == 8 and a in (0x64DF4C0, 0x64DF4A0)}
    require(got == {0x64DF4C0: 0x1680CAB, 0x64DF4A0: 0x635DE30}, "cleanup GOT")
    records, blob = HERE / "records.json", HERE / "bodies.bin"
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
        body, rels, sites, offsets = rebuild()
    else:
        row, = json.loads(records.read_text())["records"]
        body, rels = blob.read_bytes(), row["relocations"]
        sites, offsets = row["call_sites"], row["node_length_offsets"]
    require(sites == polls.call_sites(read(LSDA, 128), 0), "landing pads")
    target = read(START, END - START)
    result, edges = compare(body, target, rels, offsets)
    a, b = offsets
    for label, bad, layout in [
        ("opcode", bytes([body[0] ^ 1]) + body[1:], offsets),
        ("truncated extent", body[:-1], offsets),
        ("swapped iterator types", body, {a: offsets[b], b: offsets[a]}),
    ]:
        try:
            compare(bad, target, rels, layout)
        except ValueError:
            print("rejected", label)
            continue
        raise ValueError(f"accepted {label}")
    row = dict(start=START, end=END, size=len(body), source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(target), relocations=rels, destinations=edges,
               node_length_offsets=offsets, call_sites=sites, comparison=result)
    doc = dict(packet=HERE.name, component="evm-rpc", target_sha256=SHA, records=[row])
    if args.write:
        blob.write_bytes(body)
        records.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    require(doc == json.loads(records.read_text()) and body == blob.read_bytes(), "packet drift")
    print(f"PASS {START:#x}..{END:#x} {len(body)} B raw={result['raw_equal_bytes']} "
          f"non-reloc diffs=0 edges={len(rels)} destinations={len(edges)} LSDA rows={len(sites)}")


if __name__ == "__main__":
    main()
