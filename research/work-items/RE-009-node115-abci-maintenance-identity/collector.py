"""Rebuild the 0x3d5dca0 collector in isolation and inspect its dependencies."""
import argparse
import json
from pathlib import Path
import subprocess

from dispatch import HERE, ROOT, SRC, LocalData, Target, compare, extract, imports, location, mutations, operands, require, sha
from proof import DATA, EXTERNAL, SITE

OLD = HERE.parent / "RE-009-node115-abci-evm-filter-identity"
START = 0x3d5dca0
PATTERN = "checkpoint_probe.checkpoint_probe.*.rcgu.o"


def build_filter(out):
    deps = out / "release/deps"
    if not deps.is_dir():
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--release", "--offline", "--locked",
                        "--target-dir", out, "--manifest-path", SRC.parent / "Cargo.toml", "-j4"],
                       cwd=ROOT, check=True)
    jemalloc, = deps.glob("libtikv_jemallocator-*.rlib")
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    report = out / "libreport.rlib"
    subprocess.run([*rust, "--crate-name=report", "--crate-type=rlib", "-Ccodegen-units=1",
                    OLD / "checkpoint/report/src/lib.rs", "-o", report], check=True)
    for mode, flags in [("split", ["-Ccodegen-units=2", "-Clto=thin", "-Cllvm-args=-inline-threshold=850",
                                    "-Cllvm-args=-import-instr-limit=400"]),
                        ("single", ["-Ccodegen-units=1", "-Clto=off"])]:
        dest = out / mode
        dest.mkdir(exist_ok=True)
        for obj in dest.glob("*.o"):
            obj.unlink()
        subprocess.run([*rust, "--crate-name=checkpoint_probe", "-Csymbol-mangling-version=v0",
                        "--emit=obj", "-L", f"dependency={deps}", "--extern", f"report={report}",
                        "--extern", f"tikv_jemallocator={jemalloc}", "-Cllvm-args=-hoist-common-insts=false",
                        *flags, (HERE / "collector.rs").relative_to(ROOT), "--out-dir", dest], check=True, cwd=ROOT)


def audit_filter(out, write):
    target = Target()
    native = target.body(START)
    print("node #115", sha(target.data), hex(START), len(native), sha(native))
    # Preserve the previous comparison as an independently checkable negative.
    old, = [r for r in json.loads((OLD / "compiled.json").read_text())["records"] if r["start"] == START]
    require(old["target_body_sha256"] == sha(native) and old["source_length"] != len(native), "old extent")
    print("previous unmatched extent", old["source_length"], old["source_body_sha256"])
    _, _, negative, nf = extract(out / "single", "18from_iter_in_place", "checkpoint_probe.o")
    require(len(negative) == 781 and len(nf) == 19, "single CGU negative changed")
    print("rejected single CGU", len(negative), "bytes", len(nf), "fields", sha(negative))
    obj, name, body, fields = extract(out / "split", "18from_iter_in_place", PATTERN)
    relocs = [r for r, _ in fields]
    comp = compare(body, native, relocs)
    require(comp["relocation_qualified"] and len(body) == len(native) == 784, "collector")
    print(name, len(body), sha(body), comp)
    mutations(target, START, body, native, relocs)
    insns = target.disassemble(START, native)
    refs = operands(insns, START, START+len(native))
    require(len(insns) == 180 and len(fields) == len(refs) == 19, "instruction or operand count")
    require(set(refs) == {r["offset"] for r in relocs}, "relocation offsets")
    symbols = {**EXTERNAL, 0x1699c10: "7Display3fmt", 0x41ca900: "9Arguments",
               0x41ca800: "6Quoted", 0x3d54b40: "11InPlaceDrop", 0x3d65110: "6Filter"}
    links = []
    for r, ref in fields:
        pos = r["offset"]
        insn, addr = refs[pos]
        dest = target.relative[addr] if r["kind"] == 9 else addr
        row = dict(offset=pos, instruction=hex(insn.address), effective_va=hex(addr),
                   destination=hex(dest), source_symbol=ref)
        require(r["addend"] == -4, row)
        if dest in DATA or dest == SITE:
            idx, off, length = obj.named[ref]
            value = obj.read(idx)[off:off+length]
            if dest == SITE:
                require(length == 24 and location(target, dest) == "engine.rs:557:17", row)
                row["target_location"] = location(target, dest)
            else:
                require(value == DATA[dest] == target.read(dest, length), row)
                row["literal"] = value.hex()
        else:
            require(symbols[dest] in ref, row)
            if dest == 0x63f0a50:
                require(imports(target)[dest] == ref, row)
            else:
                row["native_fde_sha256"] = sha(target.body(dest))
        links.append(row)
    print("180 instructions, 19 operands bound. Rejected opcode and detected destination mutation.")
    record = dict(role="evm_checkpoint_select", start=START, end=START+len(native), symbol=name,
                  source_offset=0, source_length=len(body), target_body_sha256=sha(native),
                  source_body_sha256=sha(body), relocations=relocs, links=links, comparison=comp)
    result = dict(target_sha256=sha(target.data), records=[record])
    for filename, data in (("collector.bin", body), ("collector.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode())):
        path = HERE / filename
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    build_filter(args.out.resolve())
    audit_filter(args.out.resolve(), args.write)
