#!/usr/bin/env python3
"""Static RE-009 identity verification for node #115 ABCI state restore & height check (0x3c12800..0x3c12af5)."""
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

START = 0x3c12800
EXPECTED_LEN = 757
EXPECTED_INSNS = 182
EXPECTED_RELOCS = 33
SRC = HERE / "probe/src"

CODE = {
    0x4468c20: "15find_checkpoint",
    0x38dbd80: "11resolve_tag",
    0x3c13520: "15load_state_tag1",
    0x635de30: "_rjem_sdallocx",
    0x420b9c0: "15c_staking_step1",
    0x3c374e0: "15c_staking_step2",
    0x420b900: "12sub_ed8_step",
    0x3bec320: "13sub_40c0_step",
    0x5c87d50: "4Once4call",
    0x1680c10: "6option13unwrap_failed",
    0x1680c30: "6result13unwrap_failed",
    0x167bbeb: "9panicking13assert_failed",
    0x1680cab: "16panic_in_cleanup",
    0x3d13b10: "drop_in_place$LT$alloc..boxed..Box$LT$bridge..AbciState",
    0x3d13a40: "drop_in_place$LT$bridge..LoadContext",
}
DATA = {
    0x7bc44d: b"called `Result::unwrap()` on an `Err` value",
}
LOC = {
    0x63fe278: "once.rs:219:20",
    0x6476750: "state.rs:76:77",
    0x6476778: "state.rs:79:100",
    0x6476790: "state.rs:82:21",
}


def build(out):
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "build",
            "--lib",
            "--locked",
            "--release",
            "--offline",
            "--manifest-path",
            SRC.parent / "Cargo.toml",
            "--target-dir",
            out,
            "-j4",
        ],
        cwd=ROOT,
        check=True,
    )
    deps = out / "release/deps"
    cmd = [
        "rustc",
        "+1.95.0",
        "--edition=2024",
        "-Copt-level=3",
        "-Coverflow-checks=yes",
        "-Ccodegen-units=1",
        "-Clto=off",
        "-L",
        f"dependency={deps}",
    ]
    for lib in ("tikv_jemallocator", "anyhow"):
        (path,) = sorted(deps.glob(f"lib{lib}-*.rlib"))
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libbridge.rlib"
    subprocess.run(
        [
            *cmd,
            "-Zshare-generics=yes",
            "--crate-type=rlib",
            "--crate-name",
            "bridge",
            "-Cembed-bitcode=yes",
            SRC / "lib.rs",
            "-o",
            bridge,
        ],
        env={**os.environ, "RUSTC_BOOTSTRAP": "bridge"},
        cwd=ROOT,
        check=True,
    )
    for mode in ("restore", "deferred_tag_drop"):
        dest = out / mode
        dest.mkdir(exist_ok=True)
        src = SRC / "main.rs"
        if mode == "deferred_tag_drop":
            # Semantic counterexample: keeping `tag` live across `assert_eq!` and post-restore resets.
            code = src.read_text()
            require("    drop(tag);\n" in code, "drop(tag) anchor")
            alt_src = dest / "main.rs"
            alt_src.write_text(
                code.replace("    drop(tag);\n", "").replace(
                    "../../../../../src/", (ROOT / "src").as_posix() + "/"
                )
            )
            src = alt_src
        for obj in sorted(dest.glob("boundary.boundary.*.rcgu.o")):
            obj.unlink()
        subprocess.run(
            [
                *cmd,
                "--extern",
                f"bridge={bridge}",
                "--crate-name",
                "boundary",
                src,
                "-Csave-temps",
                "--out-dir",
                dest,
                "-Clto=thin",
                "-Ccodegen-units=1",
            ],
            cwd=ROOT,
            check=True,
        )


def extract(folder, token="13restore_state17h", pattern="boundary.boundary.*.rcgu.o"):
    results = []
    for file in sorted(folder.glob(pattern)):
        data = file.read_bytes()
        if token.encode() not in data:
            continue
        require(
            data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", data, 16) == (1, 62),
            "expected little endian x86-64 ET_REL",
        )
        obj = LocalData(data)
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset : strings.index(0, offset)].decode()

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
                    kind = rinfo & 0xFFFFFFFF
                    offset, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(offset) if offset else obj.secs[index]["name"]
                    require(kind in (2, 4, 9) and pos + 4 <= size, (pos, ref))
                    require(
                        add == -4 or (kind == 2 and add == 20 and "6CONFIG" in ref),
                        (pos, kind, add, ref),
                    )
                    fields.append((dict(offset=pos, width=4, kind=kind, addend=add), ref))
            results.append((obj, name, obj.read(idx), fields))
    (result,) = results
    return result


def bindings(target, obj, fields, native):
    insns = target.disassemble(START, native)
    decoded = operands(insns, START, START + len(native))
    require(len(insns) == EXPECTED_INSNS and len(fields) == len(decoded) == EXPECTED_RELOCS, "extent or field count")
    require(set(decoded) == {r["offset"] for r, _ in fields}, "different relocation offsets")
    plt = imports(target)
    links = []
    for r, ref in fields:
        off = r["offset"]
        inst, va = decoded[off]
        dest = target.relative[va] if r["kind"] == 9 else va
        row = dict(
            offset=off,
            instruction=hex(inst.address),
            source_symbol=ref,
            effective_va=hex(va),
            destination=hex(dest),
        )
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
        elif dest == 0x6476768:
            # Static &str ("abci_state", len 10) passed by reference to 0x38dbd80.
            str_ptr = target.relative[dest]
            (str_len,) = struct.unpack("<Q", target.read(dest + 8, 8))
            require(
                ".data.rel.ro." in ref
                and str_len == 10
                and target.read(str_ptr, 10) == b"abci_state",
                row,
            )
            row["target_str_va"] = hex(str_ptr)
            row["target_str"] = "abci_state"
        elif dest == 0x6478118:
            # anyhow::Error Debug vtable (drop + size=8 + align=8 + Debug::fmt).
            require(
                ".data.rel.ro." in ref
                and struct.unpack("<QQ", target.read(dest + 8, 16)) == (8, 8)
                and target.relative[dest] == 0x3d08de0,
                row,
            )
            row["native_drop"] = "0x3d08de0"
            row["native_fmt"] = hex(target.relative[dest + 24])
        elif dest in (0x64f01c0, 0x64f01d8):
            require("6CONFIG" in ref and dest == 0x64f01c0 + r["addend"] + 4, row)
            require(
                target.relative[0x64f01c0] == 0x1568de0
                and target.read(0x64f01d8, 4) == struct.pack("<I", 3),
                row,
            )
            row["native_init"] = "0x1568de0"
        elif dest == 0x63fe250:
            require(
                ".data.rel.ro." in ref and struct.unpack("<QQ", target.read(dest + 8, 16)) == (8, 8),
                row,
            )
            methods = [target.relative[dest + i] for i in (24, 32)]
            require(methods == [0x1568980, 0x155fd80], row)
            row["native_methods"] = [hex(i) for i in methods]
        else:
            require(ref == "_Unwind_Resume" and plt[dest] == ref, row)
        links.append(row)
    return links


def verify_committed():
    target = Target()
    native = target.body(START)
    require(len(native) == EXPECTED_LEN, "native len")
    body = (HERE / "bodies.bin").read_bytes()
    compiled = json.loads((HERE / "compiled.json").read_text())
    require(compiled["target_sha256"] == sha(target.data), "target digest")
    (rec,) = compiled["records"]
    require(rec["start"] == START and rec["end"] == START + EXPECTED_LEN, "range")
    require(rec["target_body_sha256"] == sha(native), "target body sha")
    require(rec["source_body_sha256"] == sha(body) and len(body) == EXPECTED_LEN, "source body")
    relocs = rec["relocations"]
    require(len(relocs) == EXPECTED_RELOCS, "reloc count")
    comparison = compare(body, native, relocs)
    require(comparison["relocation_qualified"] and comparison == rec["comparison"], "comparison")
    mutations(target, START, body, native, relocs)
    print(
        f"Verified committed {hex(START)}..{hex(START + EXPECTED_LEN)} ({EXPECTED_LEN} B, "
        f"{EXPECTED_RELOCS} relocs, {comparison['equal_non_relocation_bytes']}/{comparison['non_relocation_bytes']} non-reloc equal)."
    )


def audit(out, write):
    target = Target()
    native = target.body(START)
    print("node #115", sha(target.data), hex(START), len(native), sha(native))
    _, _, alt, other = extract(out / "deferred_tag_drop")
    require(len(alt) != EXPECTED_LEN, "deferred_tag_drop unexpectedly matched extent")
    print("rejected deferred_tag_drop negative:", len(alt), "bytes", len(other), "fields", sha(alt))
    obj, symbol, body, fields = extract(out / "restore")
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    print(symbol, len(body), sha(body), comparison)
    require(len(body) == len(native) == EXPECTED_LEN and comparison["relocation_qualified"], "restore_state")
    mutations(target, START, body, native, relocs)
    links = bindings(target, obj, fields, native)
    print(f"{EXPECTED_INSNS} instructions, {EXPECTED_RELOCS} operands bound. Rejected opcode and detected destination mutation.")
    record = dict(
        role="state_restore_height_verify",
        symbol=symbol,
        start=START,
        end=START + len(native),
        target_body_sha256=sha(native),
        source_offset=0,
        source_length=len(body),
        source_body_sha256=sha(body),
        relocations=relocs,
        links=links,
        comparison=comparison,
        negative_controls=dict(
            deferred_tag_drop=dict(
                source_length=len(alt),
                relocation_count=len(other),
                source_body_sha256=sha(alt),
                status="rejected-extent-mismatch",
            ),
            opcode_mutation="rejected",
            destination_mutation="detected-by-readback",
        ),
    )
    result = dict(target_sha256=sha(target.data), records=[record])
    for name, data in (
        ("bodies.bin", body),
        ("compiled.json", (json.dumps(result, indent=2) + "\n").encode()),
    ):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.verify_only:
        verify_committed()
    else:
        if args.out is None:
            parser.error("--out is required unless --verify-only is set")
        if not args.reuse:
            build(args.out.resolve())
        audit(args.out.resolve(), args.write)
