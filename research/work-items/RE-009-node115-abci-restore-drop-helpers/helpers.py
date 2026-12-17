"""Static RE-009 comparison for the drop helpers reached from the #115 restore loader."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
from dispatch import (ROOT, Target, compare, extract, imports, mutations, operands, require, sha)

SRC = HERE / "probe/src"
LOADER = 0x3c12800
# role -> (start, local symbol token, instructions, relocated operands, expected destinations)
SITES = {
    "context_drop": (0x3d13a40, "drop_in_place$LT$bridge..Context$GT$", 13, 2,
                     {0x64df4a0: "_rjem_sdallocx", 0x3932230: "btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"}),
    "boxed_state_drop": (0x3d13b10, "Box$LT$bridge..State$GT$$GT$", 19, 4,
                         {0x3d14c80: "drop_in_place$LT$bridge..State$GT$", 0x64df4a0: "_rjem_sdallocx",
                          0x63f0a50: "_Unwind_Resume"}),
}
CREDITED_ELSEWHERE = {0x3d13a40: "node115-json-pair-cleanups-3d13a40 (RE-002 dependency window, raw-equal linked)"}
# Landing-pad calls in the loader that reach the two helpers.
LOADER_CALLS = {0x3c12aa0: 0x3d13b10, 0x3c12ac9: 0x3d13a40}


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j4"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("tikv_jemallocator", "anyhow", "chrono"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    dest = out / "helpers"
    dest.mkdir(exist_ok=True)
    bridge = dest / "libbridge.rlib"
    subprocess.run([*cmd, "-Zshare-generics=yes", "--crate-type=rlib", "--crate-name", "bridge",
                    "-Cembed-bitcode=yes", SRC / "lib.rs", "-o", bridge],
                   env={**os.environ, "RUSTC_BOOTSTRAP": "bridge"}, cwd=ROOT, check=True)
    for obj in dest.glob("boundary.boundary.*.rcgu.o"):
        obj.unlink()
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary", SRC / "main.rs",
                    "-Csave-temps", "--out-dir", dest, "-Clto=thin", "-Ccodegen-units=8",
                    "-Cllvm-args=-import-instr-limit=110"], cwd=ROOT, check=True)


def bind(target, start, native, fields, count, expected):
    insns = target.disassemble(start, native)
    decoded = operands(insns, start, start + len(native))
    require(len(decoded) == len(fields) == count, (hex(start), len(decoded), len(fields)))
    require(set(decoded) == {r["offset"] for r, _ in fields}, "different relocation offsets")
    plt = imports(target)
    links = []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        dest = target.relative[va] if r["kind"] == 9 else va
        require(va in expected and expected[va] in ref, (hex(va), ref))
        row = dict(offset=r["offset"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va), destination=hex(dest))
        if r["kind"] == 9:
            require(dest == 0x635de30, row)
        elif va == 0x63f0a50:
            require(plt[va] == ref, row)
        else:
            row["native_fde_sha256"] = sha(target.body(va))
        links.append(row)
    return len(insns), links


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    folder = out / "helpers"
    # The same build must still reproduce the loader that calls both helpers.
    _, loader_sym, loader, loader_fields = extract(folder, token="7restore17h")
    native = target.body(LOADER)
    check = compare(loader, native, [r for r, _ in loader_fields])
    require(len(loader) == 757 and check["relocation_qualified"], "loader context changed")
    decoded = operands(target.disassemble(LOADER, native), LOADER, LOADER + len(native))
    callers = {}
    for r, ref in loader_fields:
        inst, va = decoded[r["offset"]]
        if inst.address in LOADER_CALLS:
            require(va == LOADER_CALLS[inst.address], hex(inst.address))
            callers[va] = ref
    print("loader context", loader_sym, sha(loader), "relocation qualified; landing-pad callees bound")
    records, blobs, offset = [], b"", 0
    for role, (start, token, count_insns, count, expected) in SITES.items():
        _, symbol, body, fields = extract(folder, token=token)
        require(callers[start] in (symbol, ".text." + symbol), (role, callers[start], symbol))
        native = target.body(start)
        relocs = [r for r, _ in fields]
        comparison = compare(body, native, relocs)
        print(role, hex(start), len(body), sha(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        require(len(body) == len(native) and comparison["relocation_qualified"], role)
        mutations(target, start, body, native, relocs)
        n, links = bind(target, start, native, fields, count, expected)
        require(n == count_insns, (role, n))
        records.append(dict(role=role, symbol=symbol, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=offset,
                            source_length=len(body), source_body_sha256=sha(body),
                            relocations=relocs, links=links, comparison=comparison,
                            credit=CREDITED_ELSEWHERE.get(start, "this packet"),
                            loader_call_site=hex(next(k for k, v in LOADER_CALLS.items() if v == start))))
        blobs += body
        offset += len(body)
    print("both helpers: opcode mutation rejected, destination mutation detected")
    result = dict(target_sha256=sha(target.data), loader_context=dict(
        start=LOADER, symbol=loader_sym, source_body_sha256=sha(loader), relocation_qualified=True,
        note="consistency build only; the loader window is credited to RE-009-i3923-state-restore-height-verify"),
        records=records)
    for name, data in (("bodies.bin", blobs), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    if not args.reuse:
        build(out)
    audit(out, args.write)
