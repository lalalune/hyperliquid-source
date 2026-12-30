"""RE-011 #3918. Reth115 rmp-serde sequence, node #115. MIT."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(HERE.parent / "RE-011-evm-tx-collect-1768fe0"))
import census as tx

check = tx.check
START = 0x41933B0
WINDOW_PREFIX = "node115-evm-reth-sequence-"
PREFIX = "/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde"
# (object symbol fragment, target VA or GOT slot)
EDGES = [
    ("write_array_len", 0x3D50270), ("wire..Row", 0x44F18F0), ("wire..Row", 0x44F18F0),
    ("MaybeUnknownLengthCompound", 0x41ACEA0), ("_rjem_malloc", 0x64DF480),
    ("wire..Row", 0x44F18F0), ("wire..Row", 0x44F1BD0), ("_rjem_sdallocx", 0x64DF4A0),
    (".data.rel.ro", 0x6481FF8), ("panic_const_add_overflow", 0x64DF520),
    ("handle_error", 0x64DF498), ("_rjem_sdallocx", 0x64DF4A0), ("_Unwind_Resume", 0x63F0A50),
]
SLOTS = {0x64DF480: 0x6355830, 0x64DF498: 0x141E264, 0x64DF520: 0x1681DA0,
         0x64DF4A0: 0x635DE30, 0x6481FF8: 0x43EC7E}


def dependencies(out):
    manifest = HERE.parent / "RE-011-node115-bridge-identity-batch-13/Cargo.toml"
    args = ["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j5",
            "--manifest-path", manifest, "-p", "rmp-serde", "--target-dir"]
    plain = out.parent / "rmp"
    subprocess.run(args + [plain], check=True)
    dep, = (plain / "release/deps").glob("rmp_serde-*.d")
    path = Path(dep.read_text(encoding="utf-8").splitlines()[0].split()[1]).parents[1]
    check(path.name == "rmp-serde-1.3.0", "locked crate path")
    mapped = out.parent / "seq-mapped"
    env = dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={path}={PREFIX}")
    subprocess.run(args + [mapped], env=env, check=True)
    return mapped


def compile_seq(out, mapped, source):
    args = ["rustc", "+1.95.0", "--edition=2021", "--emit=obj", "--crate-type=bin",
            "-Clto=thin", "-Copt-level=3", "-Coverflow-checks=y", "-Ccodegen-units=16"]
    for base, names in [(out, ["rethp", "tikv_jemallocator"]), (mapped, ["serde", "rmp_serde"])]:
        deps = base / "release/deps"
        args += ["-L", "dependency=" + str(deps)]
        for name in names:
            lib, = deps.glob("lib" + name + "-*.rlib")
            args += ["--extern", name + "=" + str(lib)]
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        Path(tmp, "wire.rs").write_text(source, encoding="utf-8")
        subprocess.run(args + ["wire.rs", "--out-dir", "."], cwd=tmp, check=True)
        objects = [f.read_bytes() for f in Path(tmp).glob("wire.wire.*.o")]
    (blob, obj), = [(b, o) for b in objects if (o := tx.q.object_function(b, "11collect_seq"))]
    elf = tx.ELFFile(BytesIO(blob))
    symbol, = [s.name for s in elf.get_section_by_name(".symtab").iter_symbols()
               if "11collect_seq" in s.name and s["st_info"]["type"] == "STT_FUNC"]
    return elf, symbol, obj


def measure(image, elf, symbol, obj):
    fde = image.extent(START)
    c = tx.compare(image, START, obj)
    sites = {}
    for r, (token, addr) in zip(obj["relocations"], EDGES, strict=True):
        sym = r["object_symbol"]
        kind = 9 if addr in SLOTS and addr != 0x6481FF8 else 2 if addr == 0x6481FF8 else 4
        check(r["kind"] == kind and r["addend"] == -4 and r["width"] == 4, "operand")
        check(token in sym and c["symbol_to_target"][sym] == [hex(addr)], "destination")
        op = {9: b"\xff\x15", 4: b"\xe8", 2: b"\x48\x8d\x3d"}[kind]
        site = START + r["offset"] - len(op)
        check(image.read(site, len(op)) == op, "instruction")
        sites[hex(site)] = hex(addr)
    table = tx.ELFFile(BytesIO(image.data)).get_section_by_name(".rela.dyn").data()
    actual = {off: val for off, info, val in struct.iter_unpack("<QQq", table) if info == 8 and off in SLOTS}
    check(actual == SLOTS, "relative slots")
    check(tx.dynamic(image)["0x64ee178"] == "_Unwind_Resume", "PLT")
    loc, = [r for r in obj["relocations"] if r["kind"] == 2]
    path = (PREFIX + "/src/encode.rs").encode()
    check(bytes.fromhex(loc["data"]) == struct.pack("<QQII", 0, len(path), 525, 17), "Location")
    (pos, kind, section, offset), = tx.relocations(elf, loc["object_symbol"])
    check(pos == 0 and kind == 1 and offset >= 0, "Location pointer")
    check(section.data()[offset:offset+len(path)] == image.read(actual[0x6481FF8], len(path)) == path,
          "source path")
    parent = json.loads((HERE.parent / "RE-011-evm-reth-inner-44eeea0/census.json").read_bytes())
    callers = tx.v.callers(image, START)
    check(parent["records"][0]["calls"]["tx"] == ["0x44ef089"] and "0x44ef089" in callers, "block call")
    check([s for s, a in sites.items() if a == "0x44f18f0"] ==
          sorted(set(parent["records"][1]["callers"]) & sites.keys()), "signed calls")
    body = bytes.fromhex(obj["hex"])
    record = dict(start=START, end=fde["end"], symbol=symbol, length=len(body),
                  source_offset=0, source_body_sha256=tx.sha(body), comparison=c,
                  relocations=obj["relocations"], unwind=tx.unwind(elf, symbol, image, fde),
                  callers=callers, sites=sites, slots={hex(k): hex(v) for k, v in sorted(actual.items())},
                  path=path.decode(), path_section=section.name, path_addend=offset,
                  helpers={hex(a): image.extent(a) for _, a in EDGES if a not in SLOTS and a != 0x63F0A50})
    return dict(target_sha256=tx.v.TARGET_SHA, records=[record]), body


def build_delta(records, bodies_sha, census_sha):
    r, = records
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    window = dict(id=WINDOW_PREFIX+"41933b0", component="foundation", dependency="vendored-crates",
                  target="node115", label="rmp-serde 1.3.0 collect_seq for Reth115 transaction rows (0x41933b0)",
                  start=START, end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=0, length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="published-crate rebuild",
                  boundary_basis="Full FDE, block and signed xrefs, equal rustc 1.95.0 STT_FUNC, Location and CFI",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 1, "registered sequence")
    for row in rows:
        doc["windows"].remove(row)
        filename = "dep-vendored-crates-06.json"
        shard = ROOT / "research/byte-windows" / filename
        data = json.loads(shard.read_bytes())
        data["windows"].append(row)
        save(shard, data)
    save(index, doc)


def save(path, data):
    style = dict(indent=2) if path.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
    path.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    out = tx.build()
    mapped = dependencies(out)
    source = (HERE / "wire.rs").read_text(encoding="utf-8")
    result, body = measure(image, *compile_seq(out, mapped, source))
    check(measure(image, *compile_seq(out, mapped, source)) == (result, body), "two builds")
    r, = result["records"]
    c = r["comparison"]
    print("Two builds", hex(START), hex(r["end"]), c["raw_equal_bytes"], "/", len(body),
          "raw equal, masked", c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
    print("callers", r["callers"], "sites", r["sites"], "slots", r["slots"])
    print("Location", r["path"], c["data_literals"], "LSDA", r["unwind"]["lsda"])
    tx.controls(image, r, body)
    for label, variant in [
        ("non-inline", source.replace("impl Serialize for Row {", "impl Serialize for Row {\n#[inline(never)]")),
        ("larger row", source.replace("#[repr(transparent)]", "#[repr(C)]").replace(
            "Row(TransactionSignedWire)", "Row(TransactionSignedWire, u64)")),
    ]:
        _, _, wrong = compile_seq(out, mapped, variant)
        size = len(wrong["hex"]) // 2
        if size == len(body):
            diff = tx.q.compare(image, START, wrong)["unmasked_unequal_offsets"]
            check(diff, label)
            print("reject", label, "offsets", diff)
        else:
            print("reject", label, "length", size)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
    if args.register:
        register()
