#!/usr/bin/env python3
"""Static RE-009 identity verification for node #115 ABCI periodic save-and-link FDEs:
- 0x22ed1f0..0x22ed70a (1,306 B, live, CGU=1)
- 0x5485a60..0x5485f7f (1,311 B, slow copy 1, CGU=8)
- 0x5485f80..0x548649f (1,311 B, slow copy 2, CGU=8)
"""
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

SRC = HERE / "probe/src"

TARGETS = [
    dict(
        id="node115-fp-abci-state-save-and-link-live-22ed1f0",
        role="state_save_and_link_live",
        mode="cgu1",
        start=0x22ED1F0,
        length=1306,
        insns=253,
        relocs=42,
        code={
            0x38D8240: "20periodic_fln_and_dir",
            0x2C7D5F0: "16resolve_abci_tag",
            0x26A23D0: "16run_save_closure",
            0x1505A50: "17ensure_dir_exists",
            0x38D7F20: "9link_file",
            0x1629690: "17current_wall_time",
            0x2E41FB0: "FormattedTime",
            0x24A7C50: "NodeLabel",
            0x2600610: "Display$GT$3fmt",
            0x2600690: "Debug$GT$3fmt",
            0x2600890: "Debug$GT$3fmt",
            0x2600210: "Debug$GT$3fmt",
            0x5C9B830: "13log_formatted",
            0x635DE30: "_rjem_sdallocx",
            0x1680C30: "6result13unwrap_failed",
            0x5C87D50: "4Once4call",
            0x1680CAB: "16panic_in_cleanup",
        },
        tag_va=0x642D328,
        iso_va=0x5EADB2,
        msg_va=0x5EADC8,
        unwrap_str_va=0x5EAEA9,
        err_vtable_va=0x642D6C8,
        err_drop_va=0x2308110,
        locs={
            0x642D338: "state.rs:201:9",
            0x642D350: "state.rs:201:32",
            0x63FE278: "once.rs:219:20",
        },
    ),
    dict(
        id="node115-fp-abci-state-save-and-link-slow1-5485a60",
        role="state_save_and_link_slow_1",
        mode="cgu8",
        start=0x5485A60,
        length=1311,
        insns=255,
        relocs=42,
        code={
            0x38D8240: "20periodic_fln_and_dir",
            0x5942870: "16resolve_abci_tag",
            0x4E49960: "16run_save_closure",
            0x1505A50: "17ensure_dir_exists",
            0x38D7F20: "9link_file",
            0x1629690: "17current_wall_time",
            0x4EE55D0: "FormattedTime",
            0x5616320: "NodeLabel",
            0x582A220: "Display$GT$3fmt",
            0x5829BA0: "Debug$GT$3fmt",
            0x5829EA0: "Debug$GT$3fmt",
            0x5829DA0: "Debug$GT$3fmt",
            0x5C9B830: "13log_formatted",
            0x635DE30: "_rjem_sdallocx",
            0x1680C30: "6result13unwrap_failed",
            0x5C87D50: "4Once4call",
            0x1680CAB: "16panic_in_cleanup",
        },
        tag_va=0x64AA220,
        iso_va=0x929AED,
        msg_va=0x929B03,
        unwrap_str_va=0x92A732,
        err_vtable_va=0x64AAD60,
        err_drop_va=0x562FBA0,
        locs={
            0x64AA230: "state.rs:201:9",
            0x64AA248: "state.rs:201:32",
            0x63FE278: "once.rs:219:20",
        },
    ),
    dict(
        id="node115-fp-abci-state-save-and-link-slow2-5485f80",
        role="state_save_and_link_slow_2",
        mode="cgu8",
        start=0x5485F80,
        length=1311,
        insns=255,
        relocs=42,
        code={
            0x38D8240: "20periodic_fln_and_dir",
            0x5942870: "16resolve_abci_tag",
            0x4E45A30: "16run_save_closure",
            0x1505A50: "17ensure_dir_exists",
            0x38D7F20: "9link_file",
            0x1629690: "17current_wall_time",
            0x4EE55D0: "FormattedTime",
            0x5616320: "NodeLabel",
            0x582A220: "Display$GT$3fmt",
            0x5829BA0: "Debug$GT$3fmt",
            0x5829EA0: "Debug$GT$3fmt",
            0x5829DA0: "Debug$GT$3fmt",
            0x5C9B830: "13log_formatted",
            0x635DE30: "_rjem_sdallocx",
            0x1680C30: "6result13unwrap_failed",
            0x5C87D50: "4Once4call",
            0x1680CAB: "16panic_in_cleanup",
        },
        tag_va=0x64AA220,
        iso_va=0x929AED,
        msg_va=0x929B03,
        unwrap_str_va=0x92A732,
        err_vtable_va=0x64AAD60,
        err_drop_va=0x562FBA0,
        locs={
            0x64AA230: "state.rs:201:9",
            0x64AA248: "state.rs:201:32",
            0x63FE278: "once.rs:219:20",
        },
    ),
]

FMT_TEMPLATE_VA = 0x448EF9
FMT_TEMPLATE = b"\xc0\n WARN >>> \xc0\x04 @@ \xc0\x0b @@ [desc: \xc0\x13] @ [periodic_fln: \xc0\n] @ [fln: \xc0\r] @ [height: \xc0\x03]\n\n\x00"
ISO_LITERAL = b"%Y-%m-%dT%H:%M:%S%.3fZ"
MSG_PREFIX = b"linked abci state"
UNWRAP_STR = b"called `Result::unwrap()` on an `Err` value"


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
        (path,) = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    base = out / "libbase_crate.rlib"
    subprocess.run(
        [
            *cmd,
            "-Zshare-generics=yes",
            "--crate-type=rlib",
            "--crate-name",
            "base_crate",
            "-Cembed-bitcode=yes",
            SRC / "lib.rs",
            "-o",
            base,
        ],
        env={**os.environ, "RUSTC_BOOTSTRAP": "base_crate"},
        cwd=ROOT,
        check=True,
    )
    for mode, cgu, neg in (("cgu1", 1, False), ("cgu8", 8, False), ("unscoped_slot", 1, True)):
        dest = out / mode
        dest.mkdir(exist_ok=True)
        src = SRC / "main.rs"
        if neg:
            code = src.read_text()
            old = (
                "    let SaveLinkResult { primary, inner } = {\n"
                "        let mut slot = 0u64;\n"
                "        run_save_closure((state, &mut slot, &periodic_fln), 1)\n"
                "    };"
            )
            new = (
                "    let mut slot = 0u64;\n"
                "    let SaveLinkResult { primary, inner } = "
                "run_save_closure((state, &mut slot, &periodic_fln), 1);"
            )
            require(old in code, "slot scope anchor")
            alt_src = dest / "main.rs"
            alt_src.write_text(
                code.replace(old, new).replace(
                    "../../../../../src/", (ROOT / "src").as_posix() + "/"
                )
            )
            src = alt_src
        for obj in dest.glob("boundary.boundary.*.rcgu.o"):
            obj.unlink()
        subprocess.run(
            [
                *cmd,
                "--extern",
                f"base_crate={base}",
                "--crate-name",
                "boundary",
                src,
                "-Csave-temps",
                "--out-dir",
                dest,
                "-Clto=thin",
                f"-Ccodegen-units={cgu}",
            ],
            cwd=ROOT,
            check=True,
        )


def extract(folder, token="19save_and_link_state17h", pattern="boundary.boundary.*.rcgu.o"):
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
                        add == -4 or (kind == 2 and add == 12 and "10LAZY_LABEL" in ref),
                        (pos, kind, add, ref),
                    )
                    fields.append((dict(offset=pos, width=4, kind=kind, addend=add), ref))
            results.append((obj, name, obj.read(idx), fields))
    (result,) = results
    return result


def bindings(target, obj, fields, native, spec):
    start = spec["start"]
    insns = target.disassemble(start, native)
    decoded = operands(insns, start, start + len(native))
    require(len(insns) == spec["insns"] and len(fields) == len(decoded) == spec["relocs"], "extent/count")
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
        if dest in spec["code"]:
            require(spec["code"][dest] in ref, row)
            row["native_fde_sha256"] = sha(target.body(dest))
        elif dest == spec["tag_va"]:
            str_ptr = target.relative[dest]
            (str_len,) = struct.unpack("<Q", target.read(dest + 8, 8))
            require(
                ".data.rel.ro." in ref and str_len == 10 and target.read(str_ptr, 10) == b"abci_state",
                row,
            )
            row["target_str_va"] = hex(str_ptr)
            row["target_str"] = "abci_state"
        elif dest == spec["iso_va"]:
            require(target.read(dest, len(ISO_LITERAL)) == ISO_LITERAL, row)
            obj.constant(ref, ISO_LITERAL)
            row["literal"] = ISO_LITERAL.decode()
        elif dest == spec["msg_va"]:
            require(target.read(dest, len(MSG_PREFIX)) == MSG_PREFIX, row)
            row["literal_prefix"] = MSG_PREFIX.decode()
        elif dest == FMT_TEMPLATE_VA:
            require(target.read(dest, len(FMT_TEMPLATE)) == FMT_TEMPLATE, row)
            obj.constant(ref, FMT_TEMPLATE)
            row["literal"] = FMT_TEMPLATE.hex()
        elif dest == spec["unwrap_str_va"]:
            require(target.read(dest, len(UNWRAP_STR)) == UNWRAP_STR, row)
            obj.constant(ref, UNWRAP_STR)
            row["literal"] = UNWRAP_STR.decode()
        elif dest == spec["err_vtable_va"]:
            require(
                ".data.rel.ro." in ref
                and struct.unpack("<QQ", target.read(dest + 8, 16)) == (8, 8)
                and target.relative[dest] == spec["err_drop_va"],
                row,
            )
            row["native_drop"] = hex(spec["err_drop_va"])
            row["native_fmt"] = hex(target.relative[dest + 24])
        elif dest in spec["locs"]:
            require(location(target, dest) == spec["locs"][dest] and ".data.rel.ro." in ref, row)
            row["target_location"] = spec["locs"][dest]
        elif dest in (0x64F0190, 0x64F0198, 0x64F01A8):
            require("10LAZY_LABEL" in ref, row)
            require(
                target.relative[0x64F0190] == 0x15689D0
                and target.read(0x64F01A8, 4) == struct.pack("<I", 3),
                row,
            )
            row["native_init"] = "0x15689d0"
        elif dest == 0x63FE250:
            require(
                ".data.rel.ro." in ref and struct.unpack("<QQ", target.read(dest + 8, 16)) == (8, 8),
                row,
            )
            methods = [target.relative[dest + i] for i in (24, 32)]
            require(methods == [0x1568980, 0x155FD80], row)
            row["native_methods"] = [hex(i) for i in methods]
        else:
            require(ref == "_Unwind_Resume" and plt[dest] == ref, row)
        links.append(row)
    return links


def verify_committed():
    target = Target()
    bodies = (HERE / "bodies.bin").read_bytes()
    compiled = json.loads((HERE / "compiled.json").read_text())
    require(compiled["target_sha256"] == sha(target.data), "target digest")
    require(len(compiled["records"]) == 3, "expected 3 records")
    tot_bytes = tot_nonrel = 0
    for rec, spec in zip(compiled["records"], TARGETS):
        start = spec["start"]
        native = target.body(start)
        require(len(native) == spec["length"] and rec["start"] == start and rec["end"] == start + len(native), "range")
        require(rec["target_body_sha256"] == sha(native), "target body sha")
        src = bodies[rec["source_offset"] : rec["source_offset"] + rec["source_length"]]
        require(len(src) == spec["length"] and sha(src) == rec["source_body_sha256"], "source body")
        relocs = rec["relocations"]
        require(len(relocs) == spec["relocs"], "reloc count")
        cmp_res = compare(src, native, relocs)
        require(cmp_res["relocation_qualified"] and cmp_res == rec["comparison"], "comparison")
        mutations(target, start, src, native, relocs)
        tot_bytes += cmp_res["bytes"]
        tot_nonrel += cmp_res["equal_non_relocation_bytes"]
    print(f"Verified committed 3/3 ABCI save_and_link FDEs ({tot_bytes} B, 126 relocs, {tot_nonrel}/{tot_nonrel} non-reloc equal).")


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    _, _, alt, alt_fields = extract(out / "unscoped_slot")
    require(len(alt) != 1306 and len(alt) != 1311, "unscoped_slot unexpectedly matched extent")
    print("rejected unscoped_slot negative:", len(alt), "bytes", len(alt_fields), "fields", sha(alt))

    extracted = {mode: extract(out / mode) for mode in ("cgu1", "cgu8")}
    bodies = bytearray()
    mode_offsets = {}
    for mode in ("cgu1", "cgu8"):
        mode_offsets[mode] = len(bodies)
        bodies.extend(extracted[mode][2])

    records = []
    for spec in TARGETS:
        obj, symbol, body, fields = extracted[spec["mode"]]
        native = target.body(spec["start"])
        relocs = [r for r, _ in fields]
        comparison = compare(body, native, relocs)
        require(len(body) == len(native) == spec["length"] and comparison["relocation_qualified"], spec["role"])
        mutations(target, spec["start"], body, native, relocs)
        links = bindings(target, obj, fields, native, spec)
        print(
            f"{spec['role']} {hex(spec['start'])}..{hex(spec['start'] + len(native))} "
            f"({len(native)} B, {spec['insns']} insns, {spec['relocs']} relocs, "
            f"raw={comparison['raw_equal_bytes']}/{comparison['bytes']}, "
            f"nonrel={comparison['equal_non_relocation_bytes']}/{comparison['non_relocation_bytes']})"
        )
        records.append(
            dict(
                id=spec["id"],
                role=spec["role"],
                profile=spec["mode"],
                symbol=symbol,
                start=spec["start"],
                end=spec["start"] + len(native),
                target_body_sha256=sha(native),
                source_offset=mode_offsets[spec["mode"]],
                source_length=len(body),
                source_body_sha256=sha(body),
                relocations=relocs,
                links=links,
                comparison=comparison,
            )
        )

    result = dict(
        target_sha256=sha(target.data),
        negative_controls=dict(
            unscoped_slot=dict(
                source_length=len(alt),
                relocation_count=len(alt_fields),
                source_body_sha256=sha(alt),
                status="rejected-extent-mismatch",
            ),
            opcode_mutation="rejected-all-3",
            destination_mutation="detected-by-readback-all-3",
        ),
        records=records,
    )
    for name, data in (
        ("bodies.bin", bytes(bodies)),
        ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()),
    ):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, len(data), sha(data))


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
