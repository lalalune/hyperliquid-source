"""Static RE-009 comparison for the owned EVM maintenance task."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-evm-filter-identity"))
from proof import ROOT, LocalData, Target, compare, imports, location, mutations, operands, require, sha

START = 0x4d98c40
SRC = HERE / "probe/src"
ENGINE = ROOT / "src/node115-abci/src/engine/maintenance.rs"


def build(out):
    # Build dependencies with Cargo, then keep regular object files for
    # inspection of the two local crate boundaries.
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j4"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("tikv_jemallocator", "anyhow", "chrono"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libbridge.rlib"
    subprocess.run([*cmd, "-Zshare-generics=yes", "--crate-type=rlib", "--crate-name", "bridge",
                    "-Cembed-bitcode=yes", SRC / "lib.rs", "-o", bridge],
                   env={**os.environ, "RUSTC_BOOTSTRAP": "bridge"}, cwd=ROOT, check=True)
    for mode in ("dispatch", "flat"):
        dest = out / mode
        dest.mkdir(exist_ok=True)
        src = SRC / "main.rs"
        if mode == "flat":
            # Counterexample with the same branches and a single drop scope.
            code = ENGINE.read_text()
            begin = code.index("    run(&*task.0, task.1);")
            end = code.index("    if daily {", begin)
            flat = code[:begin] + "    let store = &*task.0; let daily = task.1;\n" + code[end:]
            (dest / "flat.rs").write_text(flat)
            src = dest / "main.rs"
            text = (SRC / "main.rs").read_text().replace(
                "../../../../../src/node115-abci/src/engine/maintenance.rs", "flat.rs")
            src.write_text(text.replace("../../../../../src/", (ROOT / "src").as_posix() + "/"))
        for obj in dest.glob("boundary.boundary.*.rcgu.o"):
            obj.unlink()
        subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary", src,
                        "-Csave-temps", "--out-dir", dest, "-Clto=thin", "-Ccodegen-units=8",
                        "-Cllvm-args=-import-instr-limit=110"], cwd=ROOT, check=True)


def extract(folder, token="8dispatch17h", pattern="boundary.boundary.*.rcgu.o"):
    results = []
    for file in folder.glob(pattern):
        data = file.read_bytes()
        if token.encode() not in data:
            continue
        require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", data, 16) == (1, 62),
                "expected little endian x86-64 ET_REL")
        obj = LocalData(data)
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or token not in name_at(off):
                continue
            name = name_at(off)
            sec = obj.secs[idx]
            require(value == 0 and size == sec["size"] and sec["name"] == ".text." + name, name)
            fields = []
            for i, section in enumerate(obj.secs):
                if section["type"] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack("<QQq", obj.read(i)):
                    kind = rinfo & 0xffffffff
                    offset, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(offset) if offset else obj.secs[index]["name"]
                    require(kind in (2, 4, 9) and pos + 4 <= size, (pos, ref))
                    require(add == -4 or (kind == 2 and add == 20 and "6CONFIG" in ref), ref)
                    fields.append((dict(offset=pos, width=4, kind=kind, addend=add), ref))
            results.append((obj, name, obj.read(idx), fields))
    result, = results
    return result


CODE = {
    0x1629690: "bridge3now", 0x1629fb0: "bridge5local", 0x16290d0: "bridge6offset",
    0x38c40f0: "bridge3tar", 0x38c51f0: "bridge5prune", 0x38c56f0: "bridge7cleanup",
    0x1564120: "bridge12warn_cleanup", 0x150b310: "bridge4warn",
    0x1457050: "anyhow5error", 0x582a220: "LimitedDisplay", 0x457c3f0: "drop_slow",
    0x635de30: "_rjem_sdallocx", 0x1680bd0: "expect_failed", 0x5c87d50: "Once4call",
    0x4df96b0: "drop_in_place$LT$alloc..vec..Vec$LT$alloc..string..String",
    0x1680cab: "panic_in_cleanup",
}
DATA = {
    0x44bf1f: b"\x1ctar_evm_checkpoints failed: \xc0\0",
    0x43905d: b"%prune_lowest_evm_checkpoints failed: \xc0\0",
    0x43b857: b"\xc0\0",
    0x465ab7: b"Local time out of range for `NaiveDateTime`",
    0x465a95: b"`NaiveDate - TimeDelta` overflowed",
}
LOC = {
    0x649c468: "engine.rs:332:25", 0x649c450: "engine.rs:339:17",
    0x63fc160: "mod.rs:579:14", 0x63fc148: "mod.rs:2061:38", 0x63fe278: "once.rs:219:20",
}


def bindings(target, obj, fields, native, start=START, counts=(185, 38), extra=None):
    insns = target.disassemble(start, native)
    decoded = operands(insns, start, start + len(native))
    require(len(insns) == counts[0] and len(fields) == len(decoded) == counts[1], "extent or field count")
    require(set(decoded) == {r["offset"] for r, _ in fields}, "different relocation offsets")
    plt = imports(target)
    links = []
    for r, ref in fields:
        off = r["offset"]
        inst, va = decoded[off]
        dest = target.relative[va] if r["kind"] == 9 else va
        row = dict(offset=off, instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va), destination=hex(dest))
        if dest in CODE:
            require(CODE[dest] in ref, row)
            row["native_fde_sha256"] = sha(target.body(dest))
        elif dest in DATA:
            require(target.read(dest, len(DATA[dest])) == DATA[dest], row)
            obj.constant(ref, DATA[dest])
            row["literal"] = DATA[dest].hex()
        elif dest in LOC:
            require(location(target, dest) == LOC[dest] and ".data.rel.ro." in ref, row)
            row["target_location"] = LOC[dest]
        elif dest in (0x64f01c0, 0x64f01d8):
            require("6CONFIG" in ref and dest == 0x64f01c0 + r["addend"] + 4, row)
            require(target.relative[0x64f01c0] == 0x1568de0 and
                    target.read(0x64f01d8, 4) == struct.pack("<I", 3), row)
            row["native_init"] = "0x1568de0"
        elif dest == 0x63fe250:
            require(".data.rel.ro." in ref and struct.unpack("<QQ", target.read(dest+8, 16)) == (8, 8), row)
            methods = [target.relative[dest+i] for i in (24, 32)]
            require(methods == [0x1568980, 0x155fd80], row)
            row["native_methods"] = [hex(i) for i in methods]
        elif extra is not None and dest != 0x63f0a50:
            extra(target, obj, dest, ref, row)
        else:
            require(ref == "_Unwind_Resume" and plt[dest] == ref, row)
        links.append(row)
    return links


def audit(out, write):
    target = Target()
    native = target.body(START)
    print("node #115", sha(target.data), hex(START), len(native), sha(native))
    _, _, alt, other = extract(out / "flat")
    require(len(alt) == 826 and len(other) == 37, "flat negative changed")
    print("rejected flat scope", len(alt), "bytes", len(other), "fields", sha(alt))
    obj, symbol, body, fields = extract(out / "dispatch")
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(symbol, len(body), sha(body), comparison)
    require(len(body) == len(native) == 832 and comparison["relocation_qualified"], "dispatcher")
    mutations(target, START, body, native, relocs)
    links = bindings(target, obj, fields, native)
    print("185 instructions, 38 operands bound. Rejected opcode and detected destination mutation.")
    record = dict(role="evm_maintenance_dispatch", symbol=symbol, start=START, end=START+len(native),
                  target_body_sha256=sha(native), source_offset=0, source_length=len(body),
                  source_body_sha256=sha(body), relocations=relocs, links=links, comparison=comparison)
    result = dict(target_sha256=sha(target.data), records=[record])
    for name, data in (("bodies.bin", body), ("compiled.json", (json.dumps(result, indent=2)+"\n").encode())):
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
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
