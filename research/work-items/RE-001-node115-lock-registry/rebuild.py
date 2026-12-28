"""Rebuild the registry destructor and validate its callers, data, and helpers on node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess

from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NAME = runpy.run_path(str(HERE.parent / "RE-001-node115-lock-name/rebuild.py"))
PREV, LIFE, MD = NAME["PREV"], NAME["LIFE"], NAME["MD"]
require, sha, read_va, name = (NAME[k] for k in ("require", "sha", "read_va", "name"))
DROP, REGISTER, GROW = 0x15516f0, 0x154c700, 0x1559e80
NAMES, EDGES = NAME["REGISTRY"], 0x64f0160
GOT = {
    0x64e0ff0: ("19lock_exclusive_slow", 0x5bb2440),
    0x64e1000: ("21unlock_exclusive_slow", 0x5bb35f0),
    0x64df4a0: NAME["GOT"][0x64df4a0],
    0x64df9f0: NAME["GOT"][0x64df9f0],
    0x64df830: ("13unwrap_failed", 0x1680c10),
    0x64dffd0: ("14panic_poisoned", 0x5c9d1a0),
}


def build(out):
    # Use the formatter's locked dependencies, including the actual node115-base crate.
    NAME["build"](out)
    deps = out / "release/deps"
    args = ["rustc", "+1.95.0", "--edition=2024", "--crate-name", "registry_probe",
            "-C", "opt-level=3", "-C", "codegen-units=1", "-C", "overflow-checks=off",
            "-C", "relocation-model=pie", "-L", f"dependency={deps}"]
    for crate in ("node115_base", "parking_lot", "rustc_hash", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])
    src = HERE.relative_to(ROOT) / "harness.rs"
    tests = out / "registry-tests"
    subprocess.run([*args, "--test", src, "-o", tests], cwd=ROOT, check=True)
    subprocess.run([tests], check=True)
    subprocess.run([*args, "-C", "lto=thin", "-C", "save-temps=yes",
                    "--out-dir", out, src], cwd=ROOT, check=True)
    path, = out.glob("registry_probe.registry_probe.*.rcgu.o")
    return NAME["Object"](path.read_bytes())


def callers(image, frames, links):
    # Decode the containing native FDEs, including two independent incoming Drop edges.
    records = []
    for start, sites in (
        (0x5649680, (0x56498c8, 0x56498cf, 0x56498d7, 0x56498df, 0x5649d79, 0x5649d81)),
        (REGISTER, (0x154c71d, 0x154c726, 0x154c72a, 0x154c737, 0x154c73c,
                    0x154c756, 0x154cc4c, 0x154ccca, 0x154cccf)),
        (0x15d2ed0, (0x15d2f49, 0x15d2f53, 0x15d2f59)),
    ):
        body = read_va(image, start, frames[start]["end"] - start)
        ins = {i.address: i for i in MD.disasm(body, start)}
        for site in sites:
            i = ins[site]
            row = dict(frame=hex(start), site=hex(site), raw=i.bytes.hex(),
                       instruction=f"{i.mnemonic} {i.op_str}")
            for op in i.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    dest = i.address + i.size + op.mem.disp
                    row["operand"] = hex(dest)
                    if i.mnemonic == "call":
                        expected = {0x56498df: REGISTER, 0x5649d81: DROP, 0x154cc4c: GROW,
                                    0x154cccf: DROP, 0x15d2f53: REGISTER}[site]
                        require(links[dest] == expected, "registry call target")
                        row["target"] = hex(expected)
            records.append(row)
    loc = 0x64ab898
    n, line, column = struct.unpack("<QII", read_va(image, loc+8, 16))
    path = read_va(image, links[loc], n).decode()
    require(records[0]["operand"] == hex(loc) and (path, line, column) ==
            ("net_utils/src/rw_lock.rs", 110, 14), "constructor caller")
    return dict(location=[path, line, column], observations=records)


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115")
    obj = build(out)
    _, extents, _ = PREV["fde_extents"](image)
    frames = {f["start"]: f for f in extents if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)
    imports = LIFE["dynamic_symbols"](image)

    def symbol(marker):
        s, = (s for s in obj.syms if s[1] == 2 and marker in s[0] and s[4])
        return s

    def native(va):
        return read_va(image, va, frames[va]["end"] - va)

    def ptr(ref, offset):
        (_, kind, add, pointee), = (r for r in obj.rels(ref[2]) if r[0] == ref[3] + offset)
        require(kind == 1, "R_X86_64_64")
        return pointee, add

    def data(ref, offset=0):
        return obj.section(ref[2])[ref[3]+offset:]

    functions = {DROP: symbol("Registered$u20$as$u20$core..ops..drop..Drop")}
    templates = {}

    def callback(ref, offset, base, target, marker):
        fn, add = ptr(ref, offset)
        require(add == 0 and marker in name(obj, fn) and links[base+offset] == target,
                "callback pointer")
        s = symbol(name(obj, fn))
        require(functions.setdefault(target, s) == s, "callback identity")
        return hex(target)

    def bind(va, raw, off, kind, addend, ref):
        label = name(obj, ref)
        disp, = struct.unpack_from("<i", raw, off)
        base = va + off + disp - addend
        edge = dict(offset=off, source_symbol=label, base=hex(base))
        if kind == 9:
            require(addend == -4, "GOTPCREL addend")
            if base == 0x64df9f8:
                require(imports[base] == label == "bcmp", "string equality")
            else:
                marker, dest = GOT[base]
                require(marker in label and links[base] == dest, "GOT target")
                edge["target"] = hex(dest)
            return edge
        require(kind == 2, "PC32")
        if "5NAMES" in label or "5EDGES" in label:
            expected = NAMES if "5NAMES" in label else EDGES
            require(base == expected and addend+4 in (0, 8, 16, 24, 32, 40), "registry field")
            edge["field"] = addend + 4
            if base not in templates:
                require(data(ref) == read_va(image, base, 48) == struct.pack("<6Q", 0, 0, 0, 0, 0, 3),
                        "LazyLock initializer")
                templates[base] = dict(raw=data(ref).hex(),
                                       initializer=callback(ref, 0, base, 0x154d220, "7default"))
        elif base in (0x63fdb88, 0x63fdae8):
            require(addend == -4 and data(ref) == read_va(image, base, 40) ==
                    struct.pack("<5Q", 0, 8, 8, 0, 0), "Once vtable")
            edge["shim"] = callback(ref, 24, base, 0x154d100, "vtable.shim")
            edge["closure"] = callback(ref, 32, base, 0x1543e40, "call_once_force")
        elif base == 0x63fdc98:
            require(va == 0x154d220 and addend in (-4, 12)
                    and data(ref) == read_va(image, base, 32) == bytes(32), "empty table")
            empty, offset = ptr(ref, 0)
            require(data(empty, offset)[:16] == read_va(image, links[base], 16) == b"\xff"*16,
                    "empty control group")
            edge["controls"] = hex(links[base])
        else:
            require(base in (0x63fdad0, 0x63fdbd8) and addend == -4 and
                    data(ref) == read_va(image, base, 24), "Once Location")
            path, offset = ptr(ref, 0)
            n, line, col = struct.unpack_from("<QII", data(ref), 8)
            file = data(path, offset)[:n]
            require(file == read_va(image, links[base], n) and file.endswith(b"/library/std/src/sync/once.rs")
                    and (line, col) == (219, 20 if va == DROP else 49), "Once file and coordinates")
            edge["location"] = [file.decode(), line, col]
        return edge

    def compare(va):
        s = functions[va]
        code, raw = obj.symbol_bytes(s), native(va)
        refs = obj.rels(s[2])
        rels = [dict(offset=x, width=4, kind=k, addend=a) for x, k, a, _ in refs]
        result = PREV["compare"](code, raw, rels)
        require(result["relocation_qualified"], f"{va:#x} off-mask differences: {result}")
        unwind = LIFE["program_frames"](image, frames[va], obj, s)
        require(unwind["source_cie"] == unwind["target_cie"] and unwind["lsda"] is None,
                "CIE or LSDA")
        # Each displacement is the final four bytes of a RIP-relative memory operand.
        fields = {i.address+i.disp_offset-va for i in MD.disasm(raw, va)
                  if i.disp_size == 4 and i.disp_offset+4 == i.size
                  and any(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP for op in i.operands)}
        require(fields == {x for x, _, _, _ in refs}, "RIP references and RELA coverage")
        operands = [bind(va, raw, *r) for r in refs]
        return dict(start=hex(va), symbol=s[0], native_sha256=sha(raw), body_sha256=sha(code),
                    comparison=result, relocations=rels, operands=operands, unwind=unwind)

    main = compare(DROP)
    require(len(main["operands"]) == 43 and set(templates) == {NAMES, EDGES}
            and set(functions) == {DROP, 0x154d220, 0x154d100, 0x1543e40}, "registry bindings")
    windows = [main, *(compare(va) for va in sorted(functions) if va != DROP)]
    code = obj.symbol_bytes(functions[DROP])
    (out / "drop.bin").write_bytes(code)

    # Distinguish false positives both outside and inside relocation fields.
    altered = bytearray(code)
    pos = 0x1551b05-DROP
    require(altered[pos:pos+4] == bytes.fromhex("486bc070"), "edge stride")
    altered[pos+3] = 56
    stride = PREV["compare"](altered, native(DROP), main["relocations"])
    require(stride["non_relocation_difference_offsets"] == [pos+3], "stride mutation")
    ref = obj.rels(functions[DROP][2])[0]
    swapped = bytearray(native(DROP))
    disp, = struct.unpack_from("<i", swapped, ref[0])
    struct.pack_into("<i", swapped, ref[0], disp + EDGES - NAMES)
    require(PREV["compare"](code, swapped, main["relocations"])["relocation_qualified"],
            "displacement-only mutation")
    try:
        bind(DROP, swapped, *ref)
    except ValueError as exc:
        require(str(exc) == "registry field", "unexpected control rejection")
    else:
        raise ValueError("swapped tables accepted")

    unresolved = []
    for va, label, fn in ((REGISTER, "register", "register_name"), (GROW, "growth", "reserve_rehash")):
        s, = (s for s in obj.syms if s[1] == 2 and (s[0] == fn if va == REGISTER else fn in s[0]))
        raw, compiled = native(va), obj.symbol_bytes(s)
        (out / f"{label}.bin").write_bytes(compiled)
        unresolved.append(dict(start=hex(va), symbol=s[0], native_bytes=len(raw), source_bytes=len(compiled),
                               native_sha256=sha(raw), body_sha256=sha(compiled)))
        print(f"{label} remains open: source {len(compiled)}, target {len(raw)} bytes")
    packet = dict(target_sha256=sha(image),
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  lockfile_sha256=sha((NAME["HERE"] / "Cargo.lock").read_bytes()),
                  callers=callers(image, frames, links), templates={hex(k): v for k,v in templates.items()},
                  windows=windows, unresolved=unresolved,
                  controls=dict(stride_difference=pos+3, rejected_table_swap=ref[0]))
    (out / "comparison.json").write_text(json.dumps(packet, indent=2) + "\n", encoding="utf-8")
    for win in windows:
        c = win["comparison"]
        print(f'{win["start"]}: {c["raw_equal_bytes"]}/{c["bytes"]} raw, '
              f'{c["equal_non_relocation_bytes"]}/{c["non_relocation_bytes"]} outside '
              f'{len(win["operands"])} bound relocations, CIE and CFI verified')
    print("Rejected 56-byte edge stride and swapped registry operand")
    return packet


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    directory = parser.parse_args().build_dir.resolve()
    replay = run(directory)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), replay)
    for filename in ("drop.bin", "growth.bin", "register.bin"):
        require((HERE / filename).read_bytes() == (directory / filename).read_bytes(), filename)
    print("Reproduced committed registry comparison and three compiler outputs")
