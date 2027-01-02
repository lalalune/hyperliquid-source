"""RE-009. Static full-FDE comparison for the three state.rs:201 publishers."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
from dispatch import ROOT, SRC, Target, LocalData, compare, imports, location, mutations, operands, require, sha

# Start, profile, native writer. Replay instantiations differ at their call operand.
SITES = {
    0x22ed1f0: ("live", 0x26a23d0),
    0x5485a60: ("slow_1", 0x4e49960),
    0x5485f80: ("slow_2", 0x4e45a30),
}


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j4"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("chrono", "anyhow", "tikv_jemallocator"):
        path, = sorted(deps.glob(f"lib{lib}-*.rlib"))
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libpublication.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    HERE / "boundary.rs", "-o", bridge], cwd=ROOT, check=True)
    for mode, units in (("live", 1), ("slow", 8)):
        dest = out / mode
        dest.mkdir(exist_ok=True)
        for obj in sorted(dest.glob("boundary.boundary.*.rcgu.o")):
            obj.unlink()
        subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary",
                        HERE / "snapshot.rs", "-Csave-temps", "--out-dir", dest, "-Clto=thin",
                        f"-Ccodegen-units={units}", "-Cllvm-args=-import-instr-limit=110"],
                       cwd=ROOT, check=True)


def extract(folder, token="7publish17h", pattern="boundary.boundary.*.rcgu.o"):
    results = []
    for file in sorted(folder.glob(pattern)):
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
                    require(add == -4 or (kind == 2 and add in (4, 20) and "6CONFIG" in ref), ref)
                    fields.append((dict(offset=pos, width=4, kind=kind, addend=add), ref))
            results.append((obj, name, obj.read(idx), fields))
    result, = results
    return result


def label(target, obj, dest, ref):
    entry, = struct.iter_unpack("<QQq", obj.read(obj.section(".rela" + ref)))
    off, info, addend = entry
    _, _, _, idx, value, _ = obj.symbols[info >> 32]
    require((off, info & 0xffffffff, addend, value) == (0, 1, 0, 0), "path slice pointer")
    require(obj.read(obj.section(ref)) == target.read(dest, 16) == struct.pack("<QQ", 0, 10),
            "abci_state slice")
    obj.constant(obj.secs[idx]["name"], b"abci_state")
    require(target.read(target.relative[dest], 10) == b"abci_state", "path literal")


def table(target, obj, dest, ref, methods):
    length = max(methods) + 8
    header = struct.pack("<QQQ", 0, 8, 8) + bytes(length-24)
    require(obj.read(obj.section(ref)) == target.read(dest, length) == header, "table header")
    entries = dict()
    for off, info, add in struct.iter_unpack("<QQq", obj.read(obj.section(".rela" + ref))):
        require((info & 0xffffffff, add) == (1, 0), "table method")
        n, _, _, idx, _, _ = obj.symbols[info >> 32]
        strings = obj.read(obj.links(obj.symtab)[0])
        name = strings[n:strings.index(0, n)].decode() if n else obj.secs[idx]["name"]
        addr, token = methods[off]
        require(token in name and target.relative[dest + off] == addr, (off, name, token))
        entries[off] = dict(symbol=name, target=hex(addr), sha256=sha(target.body(addr)))
    require(entries.keys() == methods.keys(), "method slots")
    return entries


def bindings(target, start, native, obj, fields, writer):
    live = start == 0x22ed1f0
    insns = target.disassemble(start, native)
    decoded = operands(insns, start, start + len(native))
    require(len(insns) == (253 if live else 255) and len(fields) == len(decoded) == 42,
            "extent or field count")
    require(set(decoded) == {r["offset"] for r, _ in fields}, "different relocation offsets")
    path = 0x642d328 if live else 0x64aa220
    error = 0x642d6c8 if live else 0x64aad60
    ts, message, unwrap = (0x5eadb2, 0x5eadc8, 0x5eaea9) if live else (0x929aed, 0x929b03, 0x92a732)
    literal = {
        ts: b"%Y-%m-%dT%H:%M:%S%.3fZ", message: b"linked abci state",
        unwrap: b"called `Result::unwrap()` on an `Err` value",
        0x448ef9: (b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x0b @@ [desc: \xc0\x13] @ [periodic_fln: "
                   b"\xc0\x0a] @ [fln: \xc0\x0d] @ [height: \xc0\x03]\n\n\0"),
    }
    caller = {path+16: "state.rs:201:9", path+40: "state.rs:201:32", 0x63fe278: "once.rs:219:20"}
    time, config, msg, desc, file, height = (
        (0x2e41fb0, 0x24a7c50, 0x2600610, 0x2600690, 0x2600890, 0x2600210) if live else
        (0x4ee55d0, 0x5616320, 0x582a220, 0x5829ba0, 0x5829ea0, 0x5829da0))
    path_fn = 0x2c7d5f0 if live else 0x5942870
    release, resume = 0x635de30, 0x63f0a50
    # Pin destinations by operand position too. Exchanging two display adapters
    # or selecting the other replay writer must fail even inside a masked field.
    expected = [
        0x38d8240, path, path_fn, writer, path+16, 0x1505a50, 0x38d7f20, 0x1629690,
        ts, 0x64f01a8, 0x64f0198, message, time, config, msg, desc, file, height,
        0x448ef9, 0x5c9b830, release, release, release, release, unwrap, error, path+40,
        0x1680c30, 0x64f0190, 0x64f01a8, 0x63fe250, 0x63fe278, 0x5c87d50, release,
        release, resume, release, release, resume, release, release, 0x1680cab,
    ]
    code = {
        0x38d8240: "bridge8periodic", path_fn: "boundary4path", writer: "boundary5write",
        0x1505a50: "bridge7prepare", 0x38d7f20: "bridge4link", 0x1629690: "bridge3now",
        time: "DelayedFormat", config: "core..fmt..Display", msg: "LimitedDisplay",
        desc: "LimitedDisplay", file: "LimitedDisplay", height: "LimitedDisplay",
        0x5c9b830: "6__print", release: "_rjem_sdallocx", 0x1680c30: "unwrap_failed",
        0x5c87d50: "Once4call", 0x1680cab: "panic_in_cleanup",
    }
    plt = imports(target)
    links = []
    for (r, ref), want in zip(fields, expected, strict=True):
        off = r["offset"]
        inst, va = decoded[off]
        dest = target.relative[va] if r["kind"] == 9 else va
        row = dict(offset=off, instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va), destination=hex(dest))
        require(dest == want, (row, hex(want)))
        if dest in code:
            require(code[dest] in ref, row)
            row["native_fde_sha256"] = sha(target.body(dest))
        elif dest in literal:
            obj.constant(ref, literal[dest])
            require(target.read(dest, len(literal[dest])) == literal[dest], row)
            row["literal"] = literal[dest].hex()
        elif dest in caller:
            require(location(target, dest) == caller[dest] and ".data.rel.ro." in ref, row)
            row["target_location"] = caller[dest]
        elif dest == path:
            label(target, obj, dest, ref)
            row["component"] = "abci_state"
        elif dest in (0x64f0190, 0x64f0198, 0x64f01a8):
            require("6CONFIG" in ref and dest == 0x64f0190 + r["addend"] + 4, row)
            require(target.relative[0x64f0190] == 0x15689d0 and
                    target.read(0x64f01a8, 4) == struct.pack("<I", 3), row)
            row["native_init"] = "0x15689d0"
        elif dest == error:
            drop = 0x2308110 if live else 0x562fba0
            row["table"] = table(target, obj, dest, ref, {
                0: (drop, "drop_in_place$LT$anyhow..Error"), 24: (0x1457040, "anyhow")})
        elif dest == 0x63fe250:
            row["table"] = table(target, obj, dest, ref, {
                24: (0x1568980, "FnOnce"), 32: (0x155fd80, "call_once_force")})
        else:
            require(dest == resume and ref == "_Unwind_Resume" and plt[dest] == ref, row)
        links.append(row)
    return links


def audit(out, write):
    t = Target()
    print("node #115", sha(t.data))
    raw = bytearray()
    records = []
    for start, (mode, writer) in SITES.items():
        live = mode == "live"
        obj, symbol, body, fields = extract(out / ("live" if live else "slow"))
        native = t.body(start)
        relocs = [r for r, _ in fields]
        require(len(body) == len(native) == (1306 if live else 1311), mode)
        comparison = compare(body, native, relocs)
        require(comparison["relocation_qualified"], mode)
        mutations(t, start, body, native, relocs)
        links = bindings(t, start, native, obj, fields, writer)
        print(mode, hex(start), len(native), "raw equal", comparison["raw_equal_bytes"],
              "outside RELA", comparison["equal_non_relocation_bytes"], "bound", len(links),
              "writer", hex(writer), "source", sha(body), "target", sha(native))
        records.append(dict(role="state_publish_snapshot_"+mode, start=start, end=start+len(native),
                            symbol=symbol, target_body_sha256=sha(native), source_offset=len(raw),
                            source_length=len(body), source_body_sha256=sha(body), relocations=relocs,
                            links=links, comparison=comparison))
        raw.extend(body)
    # Reuse the genuine other variant as a wrong-destination control.
    other = t.body(0x5485a60)
    require(compare(body, other, relocs)["relocation_qualified"], "replay mask")
    try:
        bindings(t, 0x5485a60, other, obj, fields, writer)
    except ValueError as exc:
        require("0x4e49960" in str(exc) and "0x4e45a30" in str(exc), str(exc))
    else:
        raise AssertionError("swapped writer accepted")
    print("Rejected changed opcode, detected destination change and rejected wrong replay writer.")
    result = dict(target_sha256=sha(t.data), records=records)
    for name, data in (("bodies.bin", raw), ("compiled.json", (json.dumps(result, indent=2)+"\n").encode())):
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
