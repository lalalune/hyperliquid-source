"""Static RE-009 comparison for the state data-path builder 0x38dbd80 of node #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, LocalData, Target, compare, extract, imports, mutations, operands, require, sha

START = 0x38dbd80
LOADER_CALL = 0x3c12877
PROBE = HERE / "probe"
STATIC = 0x64f06c0
CLOSURE = 0x38df5d0
DEPENDENCIES = {CLOSURE: "node115-rsc-38df5d0", 0x46dd7f0: "node115-action-wire-entry-46dd7f0",
                0x37be6f0: "node115-abci-state-diagnostic-string-37be6f0"}
TEMPLATES = {0x43d024: b"\xc0\x01.\xc0\x00", 0x44f615: b"\xc0\x12/hyperliquid_data/\xc0\x00",
             0x7a15e5: b"rmp", 0x459f60: b"json"}
GOT = {0x64e0918: (STATIC, "3ENV17h"), 0x64df9f0: (0x5c87d50, "4once5futexNtB5_4Once4call"),
       0x64df6e8: (0x141e3a0, "6format12format_inner"), 0x64df4a0: (0x635de30, "_rjem_sdallocx")}
DIRECT = {0x46dd7f0: "Display$GT$3fmt", 0x37be6f0: "6StringNtNtCsgEmfK2I1SDS_4core3fmt7Display"}


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", PROBE / "Cargo.toml", "--target-dir", out, "-j4"], cwd=ROOT, check=True)
    deps = out / "release/deps"
    jemalloc, = deps.glob("libtikv_jemallocator-*.rlib")
    dest = out / "obj"
    dest.mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=1", "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jemalloc}",
                    "--crate-type=rlib", "--crate-name", "probe", "--emit=obj", "-o", dest / "probe.o",
                    PROBE / "src/lib.rs"], cwd=ROOT, check=True)
    return dest


def local_bytes(obj, ref, n):
    if ref in obj.named:
        idx, v, size = obj.named[ref]
        return obj.read(idx)[v:v + n]
    return obj.read(obj.section(ref))[:n]


def bind(target, native, fields, obj):
    decoded = operands(target.disassemble(START, native), START, START + len(native))
    require(set(decoded) == {r["offset"] for r, _ in fields} and len(fields) == 15, "relocation offsets")
    plt = imports(target)
    windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
    links = []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r["kind"] == 9:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif va == 0x63f0a50:
            require(r["kind"] == 4 and plt[va] == ref == "_Unwind_Resume", row)
        elif va in TEMPLATES:
            raw = TEMPLATES[va]
            require(target.read(va, len(raw)) == raw == local_bytes(obj, ref, len(raw)), row)
            row["bytes"] = raw.hex()
        elif va in DIRECT:
            require(DIRECT[va] in ref, row)
            w = windows[DEPENDENCIES[va]]
            require(w["start"] == va and w["target_body_sha256"] == sha(target.body(va)), row)
            row["window"] = w["id"]
        elif va == 0x646ea50:
            head = struct.unpack("<3Q", target.read(va, 24))
            require(head == (0, 8, 8) and target.relative[va + 24] == CLOSURE and "Lanon" in ref, row)
            require(windows[DEPENDENCIES[CLOSURE]]["start"] == CLOSURE, row)
            row["vtable"] = dict(header=list(head), call_once=hex(CLOSURE))
        elif va == 0x646ea38:
            line, col = struct.unpack("<II", target.read(va + 16, 8))
            require("Lanon" in ref and local_bytes(obj, ref, 24)[16:24] == target.read(va + 16, 8), row)
            row["location"] = dict(line=line, column=col)
        else:
            require(False, row)
        links.append(row)
    return links


def audit(folder, write):
    target = Target()
    print("node #115", sha(target.data))
    obj_path = folder / "probe.o"
    obj = LocalData(obj_path.read_bytes())
    _, symbol, body, fields = extract(folder, token="9data_path17h", pattern="probe.o")
    native = target.body(START)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(symbol, len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(len(body) == len(native) == 353 and comparison["relocation_qualified"], "not relocation qualified")
    mutations(target, START, body, native, relocs)
    print("opcode mutation rejected, destination mutation detected")
    loader = target.body(0x3c12800)
    calls = operands(target.disassemble(0x3c12800, loader), 0x3c12800, 0x3c12800 + len(loader))
    require(any(i.address == LOADER_CALL and d == START for i, d in calls.values()), "loader call")
    links = bind(target, native, fields, obj)
    print("15 relocation destinations bound")
    result = dict(target_sha256=sha(target.data), records=[dict(
        role="state_data_path", symbol=symbol, start=START, end=START + len(native),
        target_body_sha256=sha(native), source_offset=0, source_length=len(body), source_body_sha256=sha(body),
        relocations=relocs, links=links, comparison=comparison, loader_call_site=hex(LOADER_CALL))])
    for name, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(build(args.out.resolve()), args.write)
