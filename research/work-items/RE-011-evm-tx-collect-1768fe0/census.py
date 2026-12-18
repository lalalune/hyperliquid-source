"""RE-011 #3918. Post-ThinLTO transaction collect, guards and drop glue. MIT."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-011-node115-evm-block-node-176cc20"
sys.path.insert(0, str(BASE))
import qualify as q

v = q.verify
check = v.require
WINDOW_PREFIX = "node115-evm-tx-collect-"
# Entries with dependency None are already registered. Recheck them as callees only.
UNITS = {
    0x1768FE0: ("from_iter_in_place", None, "in-place node to Reth115 wire transaction collect"),
    0x1768AA0: ("InPlaceDstDataSrcBufDrop", None, "wire prefix and source buffer cleanup"),
    0x4212B50: ("serialize", "first-party", "MessagePack Reth115 block serializer"),
    0x4232520: ("drop_in_place$LT$hlevm..SealedBlockWire", None, "sealed wire block drop"),
    0x4232570: ("drop_in_place$LT$hlevm..BlockBodyWire", "rust-core", "wire block body drop"),
    0x1768680: ("drop_in_place$LT$rethp..TransactionSigned$", None, "node signed transaction drop"),
    0x1768F50: ("InPlaceDrop$LT$rethp", None, "wire prefix drop"),
    0x1768CD0: ("drop_in_place$LT$rethp..TransactionSignedWire$", None, "wire signed transaction drop"),
}


def sha(b):
    return sha256(b).hexdigest()


def build():
    work = ROOT / "work/evm-collect-1768fe0"
    harness = work / "harness"
    shutil.copytree(BASE / "harness", harness, dirs_exist_ok=True)
    shutil.copy2(HERE / "transactions.rs", harness / "rethp/src/lib.rs")
    out = work / "target"
    env = dict(os.environ, CARGO_BUILD_JOBS="5")
    v.cargo("rustc", out, ["--", "-Csave-temps"], env, harness)
    return out


def relocations(elf, section):
    rel = elf.get_section_by_name(".rela" + section)
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], elf.get_section(s["st_shndx"]), r["r_addend"]


def unwind(elf, name, image, fde):
    fields = {p: (k, s.name, a) for p, k, s, a in relocations(elf, ".eh_frame")}
    pos, = [p for p, row in fields.items() if row == (2, ".text." + name, 0)]
    has_lsda = fde["lsda"] is not None
    if has_lsda:
        check(fields[pos + 9] == (2, ".gcc_except_table." + name, 0), "LSDA relocation")
    raw = elf.get_section_by_name(".eh_frame").data()[pos - 8:]
    raw = raw[:4 + int.from_bytes(raw[:4], "little")]
    target = image.read(fde["fde"], len(raw))
    # CIE reference, initial PC and LSDA pointer are independently located.
    start = 21 if has_lsda else 17
    check(raw[:4] == target[:4] and raw[12:17] == target[12:17] == struct.pack(
        "<IB", fde["end"] - fde["start"], start - 17) and raw[start:] == target[start:], "FDE program")
    lsda = b""
    table = elf.get_section_by_name(".gcc_except_table." + name)
    if has_lsda:
        lsda = table.data()
        check(image.read(fde["lsda"], len(lsda)) == lsda, "LSDA bytes")
    else:
        check(table is None, "unexpected LSDA")
    return dict(fde=fde, object_fde=raw.hex(), target_fde=target.hex(), lsda=lsda.hex())


def jump_table(elf, sym, image, at, addr):
    raw = elf.get_section_by_name(".rodata." + sym).data()
    rels = list(relocations(elf, ".rodata." + sym))
    check(len(raw) == 16 and [r[0] for r in rels] == [0, 4, 8, 12], "table extent")
    labels = []
    for off, kind, sec, addend in rels:
        check(kind == 2 and sec.name == ".text." + sym, "table symbol")
        label = at + addend - off
        check(addr + struct.unpack("<i", image.read(addr + off, 4))[0] == label, "jump target")
        labels.append(hex(label))
    return dict(address=hex(addr), object_hex=raw.hex(), target_hex=image.read(addr, 16).hex(),
                pc32_addends=[r[3] for r in rels], labels=labels)


def compare(image, at, obj):
    result = q.compare(image, at, obj)
    check(not result["unmasked_unequal_offsets"], "text differs")
    check(result["each_symbol_one_destination"] and result["distinct_symbols_distinct_destinations"],
          "inconsistent symbol bindings")
    check(result["masked_bytes"] == len(obj["relocations"]) * 4, "overlapping masks")
    # Only the still-unlinked four-entry jump table is expected to differ.
    tables = int(at in (0x1768680, 0x1768CD0))
    check(result["data_literals_unequal"] == tables, "unexpected data mismatch")
    return result


def extract(image, at, path, name, fde):
    data = path.read_bytes()
    elf = ELFFile(BytesIO(data))
    obj = q.object_function(data, name)
    result = compare(image, at, obj)
    extra = {}
    for r in obj["relocations"]:
        check(r["addend"] == -4 and r["width"] == 4, "unexpected operand")
        symbol = r["object_symbol"]
        addr = int(result["symbol_to_target"][symbol][0], 16)
        if symbol == ".rodata." + name:
            extra["jump_table"] = jump_table(elf, name, image, at, addr)
        elif "data" in r:
            literal = bytes.fromhex(r["data"])
            check(image.read(addr, len(literal)) == literal, "panic data")
            if symbol.startswith(".data.rel.ro."):
                (p, k, section, addend), = relocations(elf, symbol)
                check((p, k, addr) == (0, 1, 0x6410468), "panic location relocation")
                size = int.from_bytes(literal[8:16], "little")
                src = section.data()[addend:addend+size]
                check(len(src) == size and src == image.read(0x442E47, size), "panic file name")
                extra["panic_file"] = src.decode()
    if at == 0x4212B50:
        check(result["data_literals"] == [["0x7c8b3a", b"Reth115".hex()]], "variant key")
    check(("jump_table" in extra) == (at in (0x1768680, 0x1768CD0)), "missing table")
    return dict(symbol=name, comparison=result, callers=v.callers(image, at),
                unwind=unwind(elf, name, image, fde), relocations=obj["relocations"], **extra), bytes.fromhex(obj["hex"])


def dynamic(image):
    slots = {0x64E22D0: 0x176B890, 0x64E22C0: 0x176A1F0, 0x64DF490: 0x141E251, 0x64DF4A0: 0x635DE30,
             0x64DF4C0: 0x1680CAB, 0x64DF588: 0x635A7A0, 0x64DF6B8: 0x1680E80,
             0x6410468: 0x442E47, 0x64DF508: "memcpy", 0x64EE178: "_Unwind_Resume"}
    elf = ELFFile(BytesIO(image.data))
    found = {}
    for name in [".rela.dyn", ".rela.plt"]:
        section = elf.get_section_by_name(name)
        sym = elf.get_section(section["sh_link"])
        for off, info, a in struct.iter_unpack("<QQq", section.data()):
            if off in slots:
                if info == 8:
                    found[off] = a
                else:
                    check(info & 0xffffffff == (7 if off == 0x64EE178 else 6), "dynamic kind")
                    found[off] = sym.get_symbol(info >> 32).name
    check(found == slots, "dynamic slots")
    plt = image.read(0x63F0A50, 6)
    check(plt[:2] == b"\xff\x25" and 0x63F0A56 + struct.unpack("<i", plt[2:])[0] == 0x64EE178, "PLT")
    return {hex(k): hex(val) if isinstance(val, int) else val for k, val in found.items()}


def writer(out, dest, control=False):
    # Obtain only the two locked MessagePack dependencies from the existing build.
    rmp = out.parent / "rmp"
    manifest = HERE.parent / "RE-011-node115-bridge-identity-batch-13/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--jobs", "5", "--manifest-path", manifest, "--target-dir", rmp,
                    "-p", "rmp", "-p", "rmp-serde"], check=True, stdout=subprocess.DEVNULL)
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--emit=obj",
            "-Copt-level=3", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin"]
    for directory, crates in [(out, ["rethp", "hlevm", "tikv_jemallocator"]), (rmp, ["rmp", "rmp_serde"])]:
        deps = directory / "release/deps"
        args += ["-L", "dependency=" + str(deps)]
        for crate in crates:
            lib, = deps.glob("lib" + crate + "-*.rlib")
            args += ["--extern", crate + "=" + str(lib)]
    source = (HERE / "wire.rs").read_text()
    if control:
        source = source.replace('"Reth115"', '"Reth116"')
    (dest / "wire.rs").write_text(source)
    subprocess.run(args + ["wire.rs", "--out-dir", "."], cwd=dest, check=True)
    return sorted(dest.glob("wire.wire.*.o"))


def census(image, out, wire):
    files = sorted((out / "release/deps").glob(v.CRATE + "-*.hlevm-*.o"))
    records, bodies = [], bytearray()
    for at, (needle, dep, label) in UNITS.items():
        fde = image.extent(at)
        candidates = []
        for path in (wire if at >= 0x4000000 else files):
            elf = ELFFile(BytesIO(path.read_bytes()))
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if needle in s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                    candidates.append((path, s.name, s["st_size"]))
        (path, name, size), = [c for c in candidates if c[2] == fde["end"] - at]
        row, body = extract(image, at, path, name, fde)
        row.update(start=at, end=at+size, length=size, source_offset=len(bodies), label=label, dependency=dep,
                   source_body_sha256=sha(body),
                   candidate_lengths=sorted(c[2] for c in candidates))
        bodies.extend(body)
        records.append(row)
    return dict(target_sha256=v.TARGET_SHA, slots=dynamic(image), records=records), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        if r["start"] != 0x4232570:
            continue
        at = r["start"]
        comp = r["comparison"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(at, "x"), label=f'HyperEVM {r["label"]} ({at:#x})',
            component="evm", dependency=None if r["dependency"] == "first-party" else r["dependency"], target="node115",
            start=at, end=at+r["length"], target_body_sha256=comp["target"]["sha256"],
            source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                        body_sha256=comp["built_sha256"]),
            source_kind=("first-party clean-room rebuild" if r["dependency"] == "first-party"
                         else "sysroot and published-crate rebuild"),
            boundary_basis="Complete #115 FDE, direct call xrefs, rustc 1.95.0 post-ThinLTO FUNC, matching CFI and LSDA",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    # The repository registrar checks overlaps across the whole index and writes
    # new rows inline. Route just its generated rows to the owning shards.
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 1, "unexpected registered windows")
    for dep in ("rust-core",):
        path = f"research/byte-windows/dep-{dep}-02.json" if dep else "research/byte-windows/fp-evm.json"
        check(path in doc["shards"], "missing shard")
        shard = json.loads((ROOT / path).read_bytes())
        shard["windows"].extend(w for w in rows if w.get("dependency") == dep)
        style = dict(indent=2) if (ROOT / path).read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        (ROOT / path).write_text(json.dumps(shard, **style) + "\n")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, separators=(",", ":")) + "\n")


def controls(image, row, body):
    for label, b, rels in [
        ("short", body[:-1], row["relocations"]),
        ("long", body + b"\0", row["relocations"]),
        ("changed opcode", bytes([body[0] ^ 1]) + body[1:], row["relocations"]),
        ("missing relocation", body, row["relocations"][1:]),
        ("duplicate relocation", body, row["relocations"] + row["relocations"][:1]),
    ]:
        try:
            compare(image, row["start"], dict(hex=b.hex(), relocations=rels))
        except ValueError as exc:
            print(f"reject {label}: {exc}")
        else:
            raise ValueError("accepted " + label)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    out = build()
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        result, bodies = census(image, out, writer(out, Path(tmp)))
    print("RE-011 node #115", v.TARGET_SHA)
    for r in result["records"]:
        c = r["comparison"]
        print(hex(r["start"]), r["dependency"] or "cross-check", r["candidate_lengths"],
              "raw", c["raw_equal_bytes"], "/", r["length"], "relocs", c["relocations"],
              "unmasked differences", c["unmasked_unequal_offsets"], "CFI OK, LSDA bytes",
              len(r["unwind"]["lsda"]) // 2, "calls from", r["callers"])
    controls(image, result["records"][0], bodies[:result["records"][0]["length"]])
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        wrong, = [o for f in writer(out, Path(tmp), True)
                  if (o := q.object_function(f.read_bytes(), "serialize"))]
        bad = q.compare(image, 0x4212B50, wrong)
        check(not bad["unmasked_unequal_offsets"] and bad["data_literals_unequal"] == 1,
              "wrong-key control")
        print("reject Reth116: text still matches, key literal differs")
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, sha(data))
    if args.register:
        register()
