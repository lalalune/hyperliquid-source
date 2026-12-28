"""Static comparison of the #115 state.rs:151 caller with two real serializers."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-snapshot-identity"))
from audit import ROOT, Target, compare, extract, imports, location, mutations, operands, require, sha, table

START = 0x26a2c80
PROBE = HERE / "probe"


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", PROBE / "Cargo.toml", "--target-dir", out, "-j2"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("chrono", "anyhow", "tikv_jemallocator", "serde", "serde_json", "rmp_serde"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libencode.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    PROBE / "src/lib.rs", "-o", bridge], cwd=ROOT, check=True)
    dest = out / "serializer"
    dest.mkdir(exist_ok=True)
    for obj in dest.glob("boundary.boundary.*.rcgu.o"):
        obj.unlink()
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary",
                    HERE / "serializer.rs", "-Csave-temps", "--out-dir", dest, "-Clto=thin",
                    "-Ccodegen-units=8", "-Cllvm-args=-import-instr-limit=110"], cwd=ROOT, check=True)
    # Real format control. Change the public API, leaving all other inputs intact.
    alt = out / "compact"
    alt.mkdir(exist_ok=True)
    for obj in alt.glob("boundary.boundary.*.rcgu.o"):
        obj.unlink()
    src = (HERE / "serializer.rs").read_text(encoding="utf-8")
    require(src.count("rmp_serde::to_vec_named(s)") == 1, "named call")
    src = src.replace("rmp_serde::to_vec_named(s)", "rmp_serde::to_vec(s)")
    src = src.replace("../../../src/", (ROOT / "src").as_posix() + "/")
    (alt / "compact.rs").write_text(src, encoding="utf-8")
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary",
                    alt / "compact.rs", "-Csave-temps", "--out-dir", alt, "-Clto=thin",
                    "-Ccodegen-units=8", "-Cllvm-args=-import-instr-limit=110"], cwd=ROOT, check=True)


FREE = 0x635de30
RESUME = 0x63f0a50
SITES = [
    0x5c842e0, 0x5cab560, 0x4659e5, 0x159fca0, 0x22ebdc0, 0x6355830, 0x5f3cc0, 0x22ebc70,
    0x15020f0, 0x6437460, 0x15024a0, FREE, 0x5c842e0, 0x5c84210, 0x451210, 0x450170,
    0x458d50, 0x459010, 0x1629690, 0x5f41bd, 0x64f01a8, 0x64f0198, 0x5f41ee, 0x2e41fb0,
    0x24a7c50, 0x2600610, 0x2600210, 0x2600490, 0x43df63, 0x5c9b830, FREE, FREE,
    0x26a6af0, 0x5f431d, 0x64375e0, 0x6437478, 0x1680c30, FREE, 0x26a6bc0, 0x64f0190,
    0x64f01a8, 0x63fe250, 0x63fe278, 0x5c87d50, 0x141e264, FREE, FREE, RESUME, FREE,
    RESUME, RESUME, 0x1680cab,
]
CODE = {
    0x5c842e0: "Timespec3now", 0x5cab560: "Components", 0x159fca0: "eq_ignore_ascii_case",
    0x22ebdc0: "Snapshot$u20$as$u20$serde_core", 0x22ebc70: "Snapshot$u20$as$u20$serde_core",
    0x6355830: "_rjem_malloc", 0x15020f0: "bridge7prepare", 0x15024a0: "bridge5write",
    FREE: "_rjem_sdallocx", 0x5c84210: "sub_timespec", 0x1629690: "bridge3now",
    0x2e41fb0: "DelayedFormat", 0x24a7c50: "core..fmt..Display", 0x2600610: "LimitedDisplay",
    0x2600210: "LimitedDisplay", 0x2600490: "LimitedDisplay", 0x5c9b830: "6__print",
    0x26a6af0: "boundary9map_error", 0x26a6bc0: "boundary9map_error",
    0x1680c30: "unwrap_failed", 0x5c87d50: "Once4call", 0x141e264: "handle_error",
    0x1680cab: "panic_in_cleanup",
}
LITERAL = {
    0x4659e5: b"rmp", 0x5f3cc0: b"  ", 0x5f41bd: b"%Y-%m-%dT%H:%M:%S%.3fZ",
    0x5f41ee: b"serialized abci state", 0x5f431d: b"called `Result::unwrap()` on an `Err` value",
    0x43df63: b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x0d @@ [height: \xc0\x0e] @ [elapsed: \xc0\x03]\n\n\0",
}
NUMBERS = {
    0x451210: bytes.fromhex("00003043000030450000000000000000"),
    0x450170: bytes.fromhex("00000000000030430000000000003045"),
    0x458d50: struct.pack("<d", 1e9), 0x459010: struct.pack("<d", float("inf")),
}
CALLERS = {0x6437460: "state.rs:151:17", 0x6437478: "state.rs:151:35", 0x63fe278: "once.rs:219:20"}


def bind(t, native, obj, fields):
    instructions = t.disassemble(START, native)
    decoded = operands(instructions, START, START+len(native))
    require(len(instructions) == 316 and len(fields) == len(decoded) == 52, "body or field count")
    require(set(decoded) == {r["offset"] for r, _ in fields}, "operand offsets")
    linked = []
    for (r, ref), want in zip(fields, SITES, strict=True):
        inst, va = decoded[r["offset"]]
        addr = t.relative[va] if r["kind"] == 9 else va
        row = dict(offset=r["offset"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va), destination=hex(addr))
        require(addr == want, (row, hex(want)))
        if addr in CODE:
            require(CODE[addr] in ref, row)
            row["native_fde_sha256"] = sha(t.body(addr))
        elif addr in LITERAL:
            obj.constant(ref, LITERAL[addr])
            require(t.read(addr, len(LITERAL[addr])) == LITERAL[addr], row)
            row["literal"] = LITERAL[addr].hex()
        elif addr in NUMBERS:
            idx, pos, _ = obj.named[ref]
            n = len(NUMBERS[addr])
            require(ref.startswith(".LCPI") and obj.secs[idx]["name"] == f".rodata.cst{n}", row)
            require(obj.read(idx)[pos:pos+n] == NUMBERS[addr] == t.read(addr, n), row)
            row["literal"] = NUMBERS[addr].hex()
        elif addr in CALLERS:
            require(".data.rel.ro." in ref and location(t, addr) == CALLERS[addr], row)
            row["target_location"] = CALLERS[addr]
        elif addr == 0x64375e0:
            row["table"] = table(t, obj, addr, ref, {
                0: (0x26ade70, "drop_in_place$LT$anyhow..Error"), 24: (0x1457040, "anyhow")})
        elif addr == 0x63fe250:
            row["table"] = table(t, obj, addr, ref, {
                24: (0x1568980, "FnOnce"), 32: (0x155fd80, "call_once_force")})
        elif addr in (0x64f0190, 0x64f0198, 0x64f01a8):
            require("6CONFIG" in ref and addr == 0x64f0190 + r["addend"] + 4, row)
            require(t.relative[0x64f0190] == 0x15689d0 and t.read(0x64f01a8, 4) == struct.pack("<I", 3), row)
            row["native_init"] = "0x15689d0"
        else:
            require(addr == RESUME and imports(t)[addr] == ref == "_Unwind_Resume", row)
        linked.append(row)
    for i, j in ((4, 7), (32, 38), (25, 26), (26, 27)):
        require(fields[i][1] != fields[j][1], "expected distinct instantiations")
    return linked


def downstream(t):
    result = []
    for start, va, value in [(0x22ebdc0, 0x458fc8, b"exchange"), (0x22ebc70, 0x458fc8, b"exchange"),
                             (0x26a6af0, 0x44e417, b"\x06savep \xc0\x02: \xc0\0"),
                             (0x26a6bc0, 0x44e417, b"\x06savep \xc0\x02: \xc0\0")]:
        body = t.body(start)
        xrefs = operands(t.disassemble(start, body), start, start+len(body))
        inst, = [i for i, addr in xrefs.values() if addr == va]
        require(t.read(va, len(value)) == value, "callee data")
        result.append(dict(function=hex(start), instruction=hex(inst.address), va=hex(va), literal=value.hex()))
    return result


def audit(out, write):
    t = Target()
    native = t.body(START)
    print("node #115", sha(t.data), hex(START), len(native), sha(native))
    obj, symbol, body, fields = extract(out / "serializer", "8boundary6encode17h")
    relocs = [r for r, _ in fields]
    require(len(body) == len(native) == 1518, "different extent")
    comparison = compare(body, native, relocs)
    print(symbol, sha(body), "raw", comparison["raw_equal_bytes"], "outside RELA",
          comparison["equal_non_relocation_bytes"], "fields", len(fields))
    require(comparison["relocation_qualified"], "serializer")
    mutations(t, START, body, native, relocs)
    links = bind(t, native, obj, fields)
    refs = downstream(t)
    print("Bound all operands, verified four callee literals, rejected opcode and detected destination mutation")
    _, _, compact, alt = extract(out / "compact", "8boundary6encode17h")
    alt_relocs = [r for r, _ in alt]
    require(len(compact) == len(body) and alt_relocs == relocs, "changed compact control")
    negative = compare(compact, native, alt_relocs)
    require(not negative["relocation_qualified"] and negative["non_relocation_difference_offsets"] == [351],
            "compact control should differ at selector")
    require(body[351] == native[351] == 1 and compact[351] == 0, "struct map")
    print("Rejected same-size compact control at", hex(START+351), "source 0 target 1", sha(compact))
    record = dict(role="state_serialize_dev_null_rmp_json_live", start=START, end=START+len(native),
                  symbol=symbol, target_body_sha256=sha(native), source_offset=0, source_length=len(body),
                  source_body_sha256=sha(body), relocations=relocs, links=links, comparison=comparison)
    proof = dict(target_sha256=sha(t.data), records=[record], callee_data=refs,
                 compact_control=dict(sha256=sha(compact), relocations=alt_relocs, comparison=negative))
    for name, data in (("bodies.bin", body), ("compact.bin", compact),
                       ("compiled.json", (json.dumps(proof, indent=2)+"\n").encode())):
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
