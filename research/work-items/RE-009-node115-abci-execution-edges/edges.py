"""Static #115 RE-009 comparison of direct and shared execution helpers."""
import argparse
import csv
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
from dispatch import (ROOT, SRC, Target, LocalData, compare, imports,
                   location, operands, require, sha)

def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j4"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("chrono", "anyhow", "tikv_jemallocator"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libedges.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    HERE / "boundary.rs", "-o", bridge], cwd=ROOT, check=True)
    dest = out / "edges"
    dest.mkdir(exist_ok=True)
    for obj in dest.glob("boundary.boundary.*.rcgu.o"):
        obj.unlink()
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary",
                    HERE / "edges.rs", "-Csave-temps", "--out-dir", dest, "-Clto=thin",
                    "-Ccodegen-units=3", "-Cllvm-args=-import-instr-limit=110"],
                   cwd=ROOT, check=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-name", "depth",
                    "--crate-type=lib", "-O", "-Ccodegen-units=1", "--emit=obj",
                    "-Ztls-model=initial-exec", HERE / "depth.rs", "-o", dest / "depth.o"],
                   cwd=ROOT, check=True, env=dict(os.environ, RUSTC_BOOTSTRAP="depth"))

# Native FDE -> source symbol selector, role and ownership.
SITES = {
    0x2a8df90: ("9publisher17h", "restore_publisher_live_1", None),
    0x2c7cba0: ("9publisher17h", "restore_publisher_live_2", None),
    0x2aaf8d0: ("125drop_in_place", "restore_drop_live_1", "rust-core"),
    0x2c95b10: ("125drop_in_place", "restore_drop_live_2", "rust-core"),
    0x4468b70: ("6marker17h", "archive_marker", None),
    0x3915cf0: ("10format_err17h", "archive_format_err", "vendored-crates"),
    0x43030c0: ("3msg17hb089", "archive_error_owned", "vendored-crates"),
    0x4303130: ("3msg17h1269", "archive_error_static", "vendored-crates"),
    0x5951260: ("34drop_in_place$LT$anyhow..Error", "visor_error_drop", "rust-core"),
    0x5942b40: ("7publish17h", "replay_visor_state_write", None),
    0x5a4f110: ("38drop_in_place", "replay_root_drop", "rust-core"),
    0x2e02160: ("66drop_in_place", "live_root_drop", "rust-core"),
    0x37c8560: ("Iterator$GT$4next17h", "signer_tree_iter_next", "rust-alloc"),
    0x150bfd0: ("5DEPTH0s_0I", "apply_depth_key", "rust-std"),
    0x150d9b0: ("4Drop4drop", "apply_depth_exit", None),
}


def extract(folder, token, tls=False):
    matches = []
    pattern = "depth.o" if tls else "boundary.boundary.*.rcgu.o"
    for file in folder.glob(pattern):
        data = file.read_bytes()
        if token.encode() not in data:
            continue
        require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", data, 16) == (1, 62),
                "expected x86-64 ET_REL")
        obj = LocalData(data)
        strings = obj.read(obj.links(obj.symtab)[0])

        def symbol(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, kind, _, idx, value, size in obj.symbols:
            if kind & 15 != 2 or token not in symbol(off):
                continue
            name = symbol(off)
            section = obj.secs[idx]["name"]
            require(value == 0 and section in (".text." + name, ".text.unlikely." + name)
                    and len(obj.read(idx)) == size, name)
            if token == "34drop_in_place$LT$anyhow..Error":
                require(not any(s["type"] == 4 and obj.links(i)[1] == idx
                                for i, s in enumerate(obj.secs)), "unexpected RELA")
                matches.append((obj, name, obj.read(idx), []))
                continue
            rel = obj.section(".rela" + section)
            require(obj.links(rel) == (obj.symtab, idx), name)
            fields = []
            for pos, info, add in struct.iter_unpack("<QQq", obj.read(rel)):
                off, kind, _, index, base, length = obj.symbols[info >> 32]
                ref = symbol(off) if off else obj.secs[index]["name"]
                code = info & 0xffffffff
                field = dict(offset=pos, width=4, kind=code, addend=add)
                require(add == -4 and pos + 4 <= size, field)
                if tls:
                    require((code, kind & 15, base, length) == (22, 6, 0, 8)
                            and obj.secs[index]["name"].startswith(".tbss.") and "5DEPTH" in ref, ref)
                    field["relaxation"] = "gottpoff-ie-le"
                else:
                    require(code in (2, 4, 9), field)
                fields.append((field, ref))
            matches.append((obj, name, obj.read(idx), fields))
    result, = matches
    return result


# Slot addresses and their expected relocated values. These constrain the
# caller operands independently of the comparison masks.
GOT = {
    0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df498: ("12handle_error", 0x141e264),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab),
    0x64df6a0: ("result13unwrap_failed", 0x1680c30),
    0x64df6e8: ("format_inner", 0x141e3a0),
    0x64df830: ("option13unwrap_failed", 0x1680c10),
    0x64e00b8: ("Backtrace7capture", 0x5c8afb0),
    0x64e09e0: ("bridge5touch", 0x1505a50),
}
DIRECT = {
    0x43cd590: "6String", 0x46dd7f0: "Display",
    0x5942870: "10build_path", 0x50de010: "5write",
    0x43030c0: "3msg17hb089", 0x4303130: "3msg17h1269",
    0x4303220: "9construct17h4e9d", 0x4303170: "9construct17h03f8",
}
CONSTANTS = {
    0x605d06: b"publisher valid_", 0x60f0eb: b"publisher valid_",
    0x43aa84: b"\xc0\x01/\xc0\0",
    0x9382bc: b"called `Result::unwrap()` on an `Err` value",
}
LOCATIONS = {
    0x63fc108: "fu.rs:256:23",
    0x646ebd8: "navigate.rs:534:47",
    0x646aa60: "navigate.rs:161:36",
}


def pointers(obj, ref):
    section = obj.section(ref)
    rel = obj.section(".rela" + ref)
    require(obj.links(rel) == (obj.symtab, section), ref)
    strings = obj.read(obj.links(obj.symtab)[0])
    for pos, info, add in struct.iter_unpack("<QQq", obj.read(rel)):
        off, _, _, idx, val, _ = obj.symbols[info >> 32]
        symbol = strings[off:strings.index(0, off)].decode() if off else obj.secs[idx]["name"]
        require(info & 0xffffffff == 1, ref)
        yield pos, idx, val + add, symbol


def data_binding(t, obj, dest, ref):
    data = obj.read(obj.section(ref))
    if dest == 0x64b67b0:
        require(data == t.read(dest, 32) == struct.pack("<QQQQ", 0, 8, 8, 0), ref)
        table = {}
        for off, _, add, name in pointers(obj, ref):
            va = t.relative[dest + off]
            token = {0: "drop_in_place$LT$anyhow..Error", 24: "Debug"}[off]
            require(add == 0 and token in name, name)
            table[off] = va
        require(table == {0: 0x5951260, 24: 0x1457040}, table)
        return dict(vtable={str(k): v for k, v in table.items()})
    (pos, idx, offset, _), = pointers(obj, ref)
    require(pos == 0 and obj.secs[idx]["name"].startswith(".rodata."), ref)
    size, = struct.unpack_from("<Q", data, 8)
    text = obj.read(idx)[offset:offset+size]
    if dest == 0x648b938:
        require(data == t.read(dest, 16) == struct.pack("<QQ", 0, 12)
                and text == t.read(t.relative[dest], 12) == b"TAR_COMPLETE", ref)
        return dict(literal=text.decode(), address=t.relative[dest])
    line, column = struct.unpack_from("<II", data, 16)
    local = text.decode().split("/")[-1] + f":{line}:{column}"
    native = location(t, dest)
    require(native == LOCATIONS[dest], native)
    require(local.startswith("edges.rs:") if dest == 0x63fc108 else local == native, local)
    return dict(source_location=local, target_location=native)


def bindings(t, start, native, obj, fields, plt):
    insns = t.disassemble(start, native)
    external = operands(insns, start, start+len(native))
    if start in (0x150bfd0, 0x150d9b0):
        (field, ref), = fields
        off = field["offset"]
        require(not external and int.from_bytes(native[off:off+4], "little", signed=True)
                == -0x640, "TLS displacement")
        return [dict(offset=off, reference=ref, tls_offset=-0x640)]
    require(set(external) == {r["offset"] for r, _ in fields}, hex(start))
    links = []
    for row, ref in fields:
        ins, dest = external[row["offset"]]
        link = dict(offset=row["offset"], reference=ref, instruction=ins.address, operand=dest)
        if dest in GOT:
            token, va = GOT[dest]
            require(row["kind"] == 9 and token in ref and t.relative[dest] == va, link)
            link["resolved"] = va
        elif dest in DIRECT:
            require(DIRECT[dest] in ref and dest in t.fdes, link)
        elif dest in CONSTANTS:
            value = CONSTANTS[dest]
            if dest in (0x605d06, 0x60f0eb):
                # SIMD load of 16 bytes plus the overlapping +15 immediate.
                tail = int(insns[8].operands[1].imm).to_bytes(8, "little")
                require(insns[8].mnemonic == "movabs" and tail == b"_forever", tail)
                obj.constant(ref, value[:15] + tail)
            else:
                obj.constant(ref, value)
            require(value == t.read(dest, len(value)), ref)
            link["literal_hex"] = value.hex()
        elif dest == 0x63f0a50:
            require(ref == plt[dest] == "_Unwind_Resume", ref)
        else:
            link.update(data_binding(t, obj, dest, ref))
        links.append(link)
    return links


# Ordered subset of direct calls (including indirect calls via relocated GOT
# entries). Repeated sites matter. The last two entries are shared intermediates.
VOTE = (0x3c3a3f0, 0x3c3d240)
APPLY = (0x150bfd0,) * 4
CALLERS = {
    0x22ec9b0: (0x3c3d240,),
    0x27606d0: VOTE,
    0x2760bc0: VOTE,
    0x2ae41e0: (0x2a8df90, 0x2aaf8d0),
    0x2cde430: (0x2c7cba0, 0x2c95b10),
    0x2d23610: APPLY + (0x150d9b0,),
    0x2d25620: (0x2e02160,) * 5,
    0x38c40f0: (0x4468b70, 0x3915cf0),
    0x54848e0: (0x3c3d240,),
    0x54851a0: (0x3c3d240,),
    0x5a04e40: APPLY + (0x150d9b0,),
    0x5a06600: APPLY + (0x5a4f110, 0x150d9b0),
    0x5a07ec0: (0x5942b40, 0x5a4f110),
    0x5a08720: (0x5942b40, 0x5a4f110),
    0x5afa7f0: VOTE,
    0x5afadd0: VOTE,
    0x3c3a3f0: (0x37c8560,),
    0x3c3d240: (0x37c8560,),
}


def check_depth(insns, calls):
    index = {ins.address: i for i, ins in enumerate(insns)}
    a, b, c, d = [index[x["site"]] for x in calls[:4]]
    e = index[calls[-1]["site"]]
    code = [(i.mnemonic + " " + i.op_str).strip() for i in insns]
    require(code[a+1:b-1] == ["mov rax, qword ptr [rax]", "inc rax",
            "mov rbx, 0xffffffffffffffff", "cmovne rbx, rax"], "increment")
    require(code[c+1:d-1] == ["mov rbx, qword ptr [rax]", "cmp rbx, 1", "adc rbx, -1"],
            "decrement")
    require(code[b+1] == code[d+1] == "mov qword ptr [rax], rbx"
            and code[a-1] == code[c-1] == "xor edi, edi", "TLS get and set")
    # #115 saves a whole word on entry, then tests the low dword on both exits.
    test, = [i for i in range(a-10, a) if code[i] == "cmp rcx, 2"]
    saved = insns[test-1].op_str.split(",")[0]
    require(code[test-1] == "mov " + saved + ", rcx" and saved.startswith("qword ptr [rsp")
            and code[a-5] == f"jne {insns[a-1].address:#x}"
            and insns[a-2].mnemonic == "jmp" and insns[a-2].operands[0].imm > insns[b+1].address,
            "entry mode")
    require(code[c-3] == code[e-3] == f"cmp d{saved[1:]}, 2"
            and code[c-2] == f"je {insns[d+2].address:#x}"
            and code[e-2] == code[e-4] == f"je {insns[e+1].address:#x}"
            and insns[e-5].mnemonic == "test", "normal/unwind mode")
    return [[f"{insns[i].address:#x} {code[i]}" for i in range(lo, hi)]
            for lo, hi in ((test-2, b+2), (c-4, d+2), (e-5, e+1))]


def paths(t):
    rows = []
    selected = set(SITES) | set(VOTE)
    for start, expected in CALLERS.items():
        body = t.body(start)
        insns = t.disassemble(start, body)
        ex = operands(insns, start, start+len(body))
        calls = []
        for i, dest in ex.values():
            callee = t.relative.get(dest, dest)
            if i.mnemonic == "call" and callee in selected:
                row = dict(site=i.address, operand=dest, callee=callee)
                if callee == 0x5942b40:
                    addresses = [d for op, d in ex.values() if 0 < i.address-op.address <= 17]
                    require(addresses == [0x64b7f70, 0x64b7f80] and
                            t.read(t.relative[addresses[0]], 16) == b"visor_abci_state"
                            and t.read(addresses[0]+8, 8) == struct.pack("<Q", 16)
                            and location(t, addresses[1]) == "engine.rs:316:46", addresses)
                    row.update(label="visor_abci_state", location=location(t, addresses[1]))
                calls.append(row)
        require(tuple(x["callee"] for x in calls) == expected, (hex(start), calls))
        record = dict(start=start, end=start+len(body), body_sha256=sha(body),
                      instructions=len(insns), calls=calls)
        if expected[:4] == APPLY:
            record["depth"] = check_depth(insns, calls)
        rows.append(record)
    original = HERE.parent / "RE-009-node115-abci-checkpoint-execution/ranges.tsv"
    with original.open() as f:
        diagnostics = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")
                       if r["diagnostic_role"] != "-"}
    require(len(diagnostics) == 41, "diagnostic set")
    for r in rows[:16]:
        seed = diagnostics[r["start"]]
        require(r["end"] == int(seed["end"], 16) and r["body_sha256"] == seed["target_sha256"]
                and t.fdes[r["start"]]["fde"] == int(seed["fde"], 16), seed["diagnostic_role"])
    require(sum(r["end"]-r["start"] for r in rows[:16]) == 71218, "caller extents")
    return rows


def audit(out, write):
    t = Target()
    print("node #115", sha(t.data))
    callers = paths(t)
    print("16 open callers (71218 bytes), 2 intermediate lookups,",
          sum(len(r["calls"]) for r in callers), "selected call sites")
    raw = bytearray()
    records = []
    plt = imports(t)
    for start, (token, role, dependency) in SITES.items():
        tls = start in (0x150bfd0, 0x150d9b0)
        obj, name, source, fields = extract(out / "edges", token, tls)
        native = t.body(start)
        relocs = [r for r, _ in fields]
        result = compare(source, native, relocs)
        require(result["relocation_qualified"], role)
        links = bindings(t, start, native, obj, fields, plt)
        changed = bytearray(native)
        changed[-1 if tls else 0] ^= 1
        require(not compare(source, changed, relocs)["relocation_qualified"], "opcode")
        if fields:
            changed = bytearray(native)
            changed[fields[0][0]["offset"]] ^= 1
            require(compare(source, changed, relocs)["relocation_qualified"], "mask")
            try:
                bindings(t, start, changed, obj, fields, plt)
            except (ValueError, KeyError):
                pass
            else:
                raise AssertionError(f"wrong operand accepted for {role}")
        print(hex(start), role, len(source), "raw equal", result["raw_equal_bytes"],
              "outside RELA", result["equal_non_relocation_bytes"], "bound", len(links))
        records.append(dict(start=start, end=start+len(native), role=role, dependency=dependency,
                            symbol=name, target_body_sha256=sha(native), source_body_sha256=sha(source),
                            source_offset=len(raw), source_length=len(source), relocations=relocs,
                            links=links, comparison=result))
        raw.extend(source)
    print("Rejected altered code and altered destinations, including both TLS displacements.")
    data = dict(target_sha256=sha(t.data), callers=callers, records=records)
    for name, blob in (("compiled.json", (json.dumps(data, indent=2)+"\n").encode()),
                       ("bodies.bin", raw)):
        path = HERE / name
        if write:
            path.write_bytes(blob)
        require(path.read_bytes() == blob, name)
        print(name, sha(blob))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--reuse", action="store_true")
    args = parser.parse_args()
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
