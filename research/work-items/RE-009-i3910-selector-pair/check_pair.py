"""RE-009 / #3910. Trace L4 selector ownership and compare compiler-emitted Rust FDEs."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHARD = HERE / "storage-selector-pair.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Reuse the snapshot packet's ELF and FDE reader, not any prior comparison.
SPEC = importlib.util.spec_from_file_location(
    "snapshot_elf", HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py")
elf = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(elf)
Image, check, compare, rel32 = elf.Image, elf.check, elf.compare, elf.rel32


def sha(data):
    return hashlib.sha256(data).hexdigest()


STARTS = {"wide": 0x22B6070, "narrow": 0x22B6220}
SIZES = {"wide": 421, "narrow": 609}
# These are offsets to the displacement fields, independently checked against
# the linked Rust binary's .rela.text wherever a full-body match is claimed.
TARGET_EDGES = {
    "wide": [(0x70, "handle_error"), (0x86, "_rjem_malloc"), (0x11A, "fold"),
             (0x153, "reserve"), (0x16F, "drop_source"), (0x177, "panic_in_cleanup"),
             (0x184, "drop_wide"), (0x193, "drop_source"), (0x19B, "_Unwind_Resume"),
             (0x1A1, "panic_in_cleanup")],
    "narrow": [(0x76, "memcpy"), (0x1D1, "drop_record"), (0x1EB, "drop_source"),
               (0x20F, "drop_prefix"), (0x217, "panic_in_cleanup"), (0x230, "drop_record"),
               (0x23F, "drop_destination"), (0x249, "drop_source"), (0x251, "_Unwind_Resume"),
               (0x257, "panic_in_cleanup"), (0x25D, "panic_in_cleanup")],
}
# name -> (relocation type, target operand address, target resolved value).
BINDINGS = {
    "handle_error": (9, 0x64DF498, 0x141E264),
    "_rjem_malloc": (9, 0x64DF480, 0x6355830),
    "fold": (4, 0x2702D20, 0x2702D20),
    "reserve": (4, 0x231E050, 0x231E050),
    "drop_source": (4, 0x2829D50, 0x2829D50),
    "drop_wide": (4, 0x22FD4F0, 0x22FD4F0),
    "drop_record": (4, 0x277FC00, 0x277FC00),
    "drop_prefix": (4, 0x2778E10, 0x2778E10),
    "drop_destination": (4, 0x2305A10, 0x2305A10),
    "_Unwind_Resume": (4, 0x63F0A50, "_Unwind_Resume"),
    "memcpy": (9, 0x64DF508, "memcpy"),
    "panic_in_cleanup": (9, 0x64DF4C0, 0x1680CAB),
}


def text(image, address, size):
    return image.read(".text", address, size)


def metadata(image, start, size):
    record = image.frames[start]
    check(record["end"] == start + size, "FDE extent")
    head = image.read(".eh_frame", record["fde"], 21)
    check(head[16] == (4 if record["lsda"] else 0), "unexpected FDE augmentation")
    length = int.from_bytes(head[:4], "little") + 4
    start_cfi = 17 + head[16]
    cfi = image.read(".eh_frame", record["fde"] + start_cfi, length - start_cfi)
    if record["lsda"] is None:
        return dict(cfi=cfi.rstrip(b"\0").hex(), lsda=None)
    prefix = image.read(".gcc_except_table", record["lsda"], 3)
    check(prefix[0:2] == b"\xff\x9b" and prefix[2] < 128, "unexpected LSDA encoding")
    lsda = image.read(".gcc_except_table", record["lsda"], 3 + prefix[2])
    return dict(cfi=cfi.rstrip(b"\0").hex(), lsda=lsda.hex())


def resolve(image, addr, name):
    if name == "memcpy":
        syms = [image.symbol(info >> 32, True)[0]
                for offset, info, addend in image.relas(".rela.dyn")
                if offset == addr and info & 0xffffffff == 6 and addend == 0]
        check(syms == ["memcpy"], "GLOB_DAT memcpy")
        return syms[0]
    if BINDINGS[name][0] == 4 and name != "_Unwind_Resume":
        return addr
    return image.resolve(addr, name)


def target_edges(target, key, body):
    result = []
    for offset, name in TARGET_EDGES[key]:
        kind, addr, destination = BINDINGS[name]
        opcode = {4: b"\xe8", 9: b"\xff\x15"}[kind]
        if name == "memcpy":
            opcode = b"\x48\x8b\x1d"
        check(body[offset - len(opcode):offset] == opcode, f"{name} opcode")
        check(rel32(body, STARTS[key], offset) == addr, f"{name} operand")
        check(resolve(target, addr, name) == destination, f"{name} resolution")
        result.append(dict(offset=offset, operand=addr, destination=destination, name=name))
    return result


def direct_call(target, address, dest):
    row = text(target, address, 5)
    check(row[0] == 0xE8 and rel32(row, address, 1) == dest, "E8 destination")


def ownership(target):
    # Corroborate the observed call instructions with a whole-.text candidate
    # scan, and reject any unmatched E8 or E9 byte sequence to these entries.
    section = target.sections[".text"]
    raw = text(target, section["address"], section["size"])
    incoming = {v: [] for v in STARTS.values()}
    for match in re.finditer(rb"[\xe8\xe9]", raw):
        pos = match.start()
        if pos + 5 <= len(raw):
            dest = rel32(raw, section["address"], pos + 1)
            if dest in incoming:
                incoming[dest].append(section["address"] + pos)
    check(not set(incoming).intersection(target.got.values()), "unexpected RELATIVE pointer")
    registry = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
    owners = {w["start"]: w for w in registry
              if w["target"] == "node115" and w["component"] == "info-api"}
    path = b"info_server/src/save_l4_snapshots.rs"
    check(target.read(".rodata", 0x4318AE, len(path)) == path, "wrapper source path")
    entries = []
    for key, callback, stride, dispatch, location, column, workers in (
        ("wide", 0x2785D10, 176, 0x5C, 0x642CD30, 80, (0x22B6490, 0x22B7D50)),
        ("narrow", 0x2774990, 168, 0x11D, 0x642CD18, 45, (0x22B7510, 0x22B6CD0)),
    ):
        source = target.read(".data.rel.ro", location + 8, 16)
        check(struct.unpack("<QII", source) == (len(path), 51, column) and
              target.got[location] == 0x4318AE, "source line record")
        code = text(target, callback, 20)
        check(target.frames[callback]["end"] == callback + len(code), "callback FDE")
        check(code[:11] == b"\x53\x48\x89\xfb\xba" + struct.pack("<I", stride) + b"\xff\x15"
              and code[15:] == b"\x48\x89\xd8\x5b\xc3", "callback copy")
        check(rel32(code, callback, 11) == BINDINGS["memcpy"][1], "callback memcpy slot")
        expected = []
        for wrapper, worker in zip((0x273BB10, 0x273BD20), workers):
            for address, size in ((wrapper, 521), (worker, 2099)):
                owner = owners[address]
                check(target.frames[address]["end"] == owner["end"] == address + size
                      and owner["target_body_sha256"] == sha(text(target, address, size)),
                      "worker / dispatcher extent and digest")
            lea = text(target, wrapper + dispatch, 7)
            check(lea[:3] == b"\x4c\x8d\x15" and rel32(lea, wrapper + dispatch, 3) == callback,
                  "r10 callback")
            site = wrapper + dispatch + 0x23
            check(text(target, site - 5, 5) == b"\x41\x52\x41\x56\x53", "third stack argument")
            direct_call(target, site, worker)
            source_site = wrapper + (0xF6 if key == "wide" else 0x14B)
            lea = text(target, source_site, 7)
            check(lea[:3] == b"\x48\x8d\x0d" and rel32(lea, source_site, 3) == location,
                  "wrapper location binding")
            # Six pushes, 0x2a8 local stack bytes, return address and two
            # earlier stack arguments put the incoming callback at rsp+0x2f0.
            check(text(target, worker, 17).hex() == "554157415641554154534881eca8020000",
                  "worker frame")
            check(text(target, worker + 0x1CC, 11).hex() == "488b9c24f00200004889d9"
                  and text(target, worker + 0x1EF, 3).hex() == "4889d9"
                  and text(target, worker + 0x27E, 8).hex() == "488b8c24f0020000",
                  "worker callback -> rcx")
            calls = [worker + offset for offset in (0x1D7, 0x1F2, 0x286)]
            for call in calls:
                direct_call(target, call, STARTS[key])
            expected.extend(calls)
            entries.append(dict(key=key, wrapper=wrapper, call=site, worker=worker,
                                source=path.decode(), line=51, column=column, location=location,
                                callback=callback, callback_bytes=stride, selector_calls=calls))
        check(incoming[STARTS[key]] == sorted(expected), "unexplained E8/E9 reference")
    return entries


HELPERS = {
    "drop_source": ("8IntoIter", "4Drop4drop", 194),
    "drop_prefix": ("13drop_in_place", "11InPlaceDrop", 143),
    "drop_record": ("13drop_in_place", "8snapshot6Record", 297),
    "drop_destination": ("13drop_in_place", "24InPlaceDstDataSrcBufDrop", 199),
    "fold": ("8IntoIter", "4fold", 403),
    "reserve": ("11RawVecInner", "do_reserve_and_handle", 142),
    "drop_wide": ("13drop_in_place", "3VecINt", 202),
}


def symbols(image):
    for i in range(image.sections[".symtab"]["size"] // 24):
        name, va, size, kind = image.symbol(i)
        if kind == 2 and va and size:
            yield name, va, size


def single(items):
    rows = list(items)
    check(len(rows) == 1, "expected one compiler symbol")
    return rows[0]


def find_selector(image, key):
    ty = {"wide": "8Extended", "narrow": "8snapshot6Record"}[key]
    return single(sym for sym in symbols(image)
                  if "13selector_pair7convert" in sym[0] and ty in sym[0])


def auxiliary(image, fn, va, size, dest):
    # Already registered dependencies and callbacks. Compare complete helper
    # bodies but do not claim recursive operand placement or new windows.
    check(image.frames[va]["end"] == va + size, "linked helper extent")
    relocs = [dict(offset=site - va, type=info & 0xffffffff, addend=addend)
              for site, info, addend in image.relas(".rela.text") if va <= site < va + size]
    return dict(symbol=fn, va=va, target=dest, body=text(image, va, size).hex(),
                relocations=relocs, metadata=metadata(image, va, size))


def extract(path, key, offset):
    image = Image(path)
    symbol, va, size = find_selector(image, key)
    body = text(image, va, size)
    check(image.frames[va]["end"] == va + size, "linked selector extent")
    rows = [(site, info, add) for site, info, add in image.relas(".rela.text")
            if va <= site < va + size]
    check(len(rows) == len(TARGET_EDGES[key]), "relocation count")
    helpers = {}
    relocations = []
    for (site, info, add), (_, label) in zip(rows, TARGET_EDGES[key]):
        kind = info & 0xffffffff
        check(kind == BINDINGS[label][0], "wrong relocation kind")
        raw, value, length, sym_type = image.symbol(info >> 32)
        addr = rel32(body, va, site - va)
        destination = resolve(image, addr, label)
        if sym_type == 3:
            check(kind == 4 and value == image.sections[".text"]["address"] and
                  value + add + 4 == addr, "section-relative operand")
            raw, value, length = single(row for row in symbols(image) if row[1] == addr)
        else:
            check(add == -4, "unexpected addend")
        if label in HELPERS:
            fragment, identity, expected = HELPERS[label]
            check(fragment in raw and identity in raw and length == expected and destination == value,
                  f"{label} linkage")
            helper = auxiliary(image, raw, value, length, BINDINGS[label][2])
            check(helpers.setdefault(label, helper) == helper, "inconsistent helper")
        elif label in ("memcpy", "_Unwind_Resume"):
            check(raw == destination == label, "dynamic symbol")
        else:
            check(raw.endswith(label) and destination == value, "GOT resolution")
        relocations.append(dict(offset=site - va, type=kind, addend=add, name=label,
                                symbol=raw, source_address=addr, source_destination=destination))
    for label, needle, dest in (("copy176", "8identity", 0x2785D10),
                                ("copy168", "8function6FnOnce", 0x2774990)):
        fn, addr, length = single(row for row in symbols(image) if row[2] == 20 and
                                  "selector_pair" in row[0] and needle in row[0])
        helpers[label] = auxiliary(image, fn, addr, length, dest)
    return dict(symbol=symbol, source_va=va, source_offset=offset, length=size,
                source_body_sha256=sha(body), metadata=metadata(image, va, size),
                relocations=relocations, helpers=helpers), body


def compare_helpers(target, helpers):
    results = {}
    for name, item in sorted(helpers.items()):
        source = bytes.fromhex(item["body"])
        dest = item["target"]
        check(dest == {"copy176": 0x2785D10, "copy168": 0x2774990}.get(
            name, BINDINGS.get(name, (None, None, None))[2]), "unexpected helper")
        body = text(target, dest, len(source))
        check(metadata(target, dest, len(source)) == item["metadata"], f"{name} unwind")
        result = compare(source, body, item["relocations"])
        check(result["relocation_qualified"], f"helper shape {name}")
        results[name] = dict(target=dest, sha256=sha(body), comparison=result)
    return results


def qualify(target, key, source, build, body):
    dest = STARTS[key]
    check(len(body) == SIZES[key] == len(source), "extent mismatch")
    check([(r["offset"], r["name"]) for r in build["relocations"]] == TARGET_EDGES[key],
          "relocation offset/name mismatch")
    check(all(r["type"] == BINDINGS[r["name"]][0] for r in build["relocations"]),
          "relocation kind mismatch")
    check(build["metadata"] == metadata(target, dest, len(body)), "unwind mismatch")
    result = compare(source, body, build["relocations"])
    check(result["relocation_qualified"], "unmasked difference")
    target_edges(target, key, body)
    return result


def reject(operation, expected):
    try:
        operation()
    except ValueError as err:
        check(expected in str(err), f"wrong rejection: {err}")
    else:
        raise ValueError("corruption passed")


def controls(target, key, source, build, body):
    changed = bytearray(body)
    changed[0] ^= 1
    reject(lambda: qualify(target, key, source, build, changed), "unmasked difference")
    for index, name in TARGET_EDGES[key]:
        changed = bytearray(body)
        changed[index] ^= 1
        check(compare(source, changed, build["relocations"])["relocation_qualified"],
              "bad operand should survive masking alone")
        reject(lambda: qualify(target, key, source, build, changed), f"{name} operand")
    reject(lambda: qualify(target, key, source, build, body[:-1]), "extent mismatch")
    for field in ("lsda", "cfi"):
        altered = dict(build, metadata=dict(build["metadata"], **{field: ""}))
        reject(lambda: qualify(target, key, source, altered, body), "unwind mismatch")
    print(f"{key} rejected instruction, {len(TARGET_EDGES[key])} individually corrupted operands,"
          " shortened FDE, CFI and LSDA")


def report(builds, excerpts, flags):
    target = Image(TARGET, target=True)
    check(sha(target.data) == DIGEST, "only Linux node #115")
    observations = ownership(target)
    print("Verified two save_l4_snapshots.rs:51 dispatchers, four info-api workers,"
          " two callbacks, twelve direct selector calls")
    records = {}
    gap = text(target, STARTS["wide"] + SIZES["wide"], 11)
    check(builds["narrow"]["source_va"] - builds["wide"]["source_va"] ==
          STARTS["narrow"] - STARTS["wide"] == 432, "paired selector spacing")
    check(bytes.fromhex(flags["source_gap"]) == gap == b"\xcc" * 11, "alignment gap")
    print("Paired selectors 432 bytes apart, 11 identical alignment bytes excluded")
    for key, va in STARTS.items():
        build = builds[key]
        body = text(target, va, SIZES[key])
        off = build["source_offset"]
        source = excerpts[off:off + build["length"]]
        check(sha(source) == build["source_body_sha256"], "source excerpt")
        rec = dict(**target.frames[va], target_body_sha256=sha(body),
                   metadata=metadata(target, va, len(body)),
                   edges=target_edges(target, key, body),
                   helpers=compare_helpers(target, build["helpers"]))
        row = qualify(target, key, source, build, body)
        rec["comparison"] = row
        print(f"{key} {va:#x}: {len(body)} bytes, {row['raw_equal_bytes']} raw equal,"
              f" {row['equal_non_relocation_bytes']}/{row['non_relocation_bytes']} outside"
              f" {len(build['relocations'])} relocations, CFI and LSDA match")
        controls(target, key, source, build, body)
        print("  supporting comparisons, no credit:", ", ".join(
            f"{label} {item['comparison']['non_relocation_bytes']}B"
            for label, item in rec["helpers"].items()))
        records[key] = rec
    for name in ("drop_source", "panic_in_cleanup", "_Unwind_Resume"):
        slots = {(r["source_address"], r["source_destination"])
                 for build in builds.values() for r in build["relocations"] if r["name"] == name}
        check(len(slots) == 1, f"shared {name} linkage")
    return dict(target_sha256=DIGEST, ownership=observations, rustc_flags=flags, builds=builds,
                records=records, inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in
                    (HERE / "probe.rs", HERE / "Cargo.lock", HERE / "Cargo.toml",
                     ROOT / "src/node115-db/src/snapshot.rs",
                     HERE.parent / "RE-009-i3910-a-snapshot-vectors/verify.py")})


def shard(data):
    prefix = str(HERE.relative_to(ROOT))
    evidence = prefix + "/records.json"
    windows = []
    for key, record in data["records"].items():
        build = data["builds"][key]
        address = record["start"]
        stride = dict(wide=208, narrow=200)[key]
        windows.append(dict(
            id=f"node115-info-api-l4-selector-{address:x}", component="info-api",
            target="node115", start=address, end=record["end"],
            label=f"L4 snapshot key selector and collection into {stride}-byte entries",
            source_kind="Independent Rust 1.95.0 snapshot conversion and ownership model",
            boundary_basis="Whole #115 FDE and Rust STT_FUNC, .rela.text operands, CFI and LSDA",
            target_body_sha256=record["target_body_sha256"], evidence=evidence,
            source=dict(path=prefix + "/rebuilt.hex", encoding="hex",
                        offset=build["source_offset"], length=build["length"],
                        body_sha256=build["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["builds", key, "relocations"])))
    return dict(schema_version=1, windows=windows)


def run(args):
    print("+", " ".join(map(str, args)), flush=True)
    subprocess.run(args, cwd=ROOT, check=True)


def rebuild():
    folder = ROOT / "work/storage-selector-pair"
    folder.mkdir(parents=True, exist_ok=True)
    crate = HERE / "Cargo.toml"
    cargo_args = ["--offline", "--locked", "--release", "--manifest-path", crate,
                  "--target-dir", folder / "cargo"]
    run(["rustc", "+1.95.0", "-vV"])
    run(["cargo", "+1.95.0", "test", *cargo_args])
    deps = folder / "cargo/release/deps"
    allocator = single(deps.glob("libtikv_jemallocator-*.rlib"))
    common = ["--edition=2021", "--crate-name", "selector_pair", "--crate-type=bin",
              "-Csymbol-mangling-version=v0", "-Copt-level=3", "-Coverflow-checks=yes",
              "-Clto=thin", "-Clink-arg=-Wl,--emit-relocs"]

    def compile_pair(name, args):
        path = folder / name
        run(["rustc", "+1.95.0", *common, *args, "-L", f"dependency={deps}",
             "--extern", f"tikv_jemallocator={allocator}", "-o", path, HERE / "probe.rs"])
        return path

    sysroot = Path(subprocess.check_output(
        ["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip())
    tools = sysroot / "lib/rustlib/x86_64-unknown-linux-gnu/bin"
    run([tools / "rust-lld", "-flavor", "gnu", "--version"])
    run([tools / "opt", "--version"])
    # Query the compiler's own ThinLTO schedule using an empty module. Only
    # the order of optimization passes changes. No input IR is ever edited.
    base = subprocess.check_output(
        [tools / "opt", "-passes=thinlto<O3>", "-print-pipeline-passes", "-disable-output"],
        input="", text=True)
    check(sha(base.encode()) == "65b8f8fd3edea86246b068284edd4fc03875a8f4d81c0aa62b51fa671cbbc159",
          "unexpected ThinLTO schedule")
    adjusted = base.strip().replace("jump-threading,", "jump-threading,instsimplify,", 1)
    check(adjusted != base.strip(), "expected jump-threading pass")
    common.extend(["-Ccodegen-units=4", "-Clinker-plugin-lto", "-Clink-arg=-Wl,--lto-O3",
                   "-Clink-arg=-Wl,--thinlto-jobs=1", "-Clink-arg=-Wl,--no-relax",
                   "-Clink-arg=-Wl,-mllvm=-x86-relax-relocations=false",
                   "-Clink-arg=-Wl,-mllvm=-trap-unreachable",
                   "-Clink-arg=-Wl,-mllvm=-no-trap-after-noreturn"])

    def schedule(passes):
        return ["-Clink-arg=-Xlinker", f"-Clink-arg=--lto-newpm-passes={passes}"]

    plain = Image(compile_pair("control", schedule(base.strip())))
    extents = {key: find_selector(plain, key)[2] for key in STARTS}
    check(extents == {"wide": 418, "narrow": 86}, "unexpected control extents")
    print("Ordinary optimization schedule, 418/421 and 86/609 bytes, both rejected")
    collector = single(n for n, _, _ in symbols(plain)
                       if "from_iter_in_place" in n and "7convert" in n and "6Record" in n)
    hint = f"-Cllvm-args=-force-attribute={collector}:alwaysinline"
    compiled = compile_pair("selectors", schedule(adjusted) + [hint])
    excerpts = bytearray()
    builds = {}
    for key in STARTS:
        builds[key], body = extract(compiled, key, len(excerpts))
        excerpts.extend(body)
    gap = text(Image(compiled), builds["wide"]["source_va"] + SIZES["wide"], 11)
    flags = dict(common=common, control_extents=extents, pipeline_sha256=sha(base.encode()),
                 optimization="instsimplify after first jump-threading", hint=hint, source_gap=gap.hex())
    return builds, bytes(excerpts), flags


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--rebuild", action="store_true")
    args.add_argument("--write", action="store_true")
    opts = args.parse_args()
    record_file = HERE / "records.json"
    source_file = HERE / "rebuilt.hex"
    if opts.rebuild:
        builds, excerpts, flags = rebuild()
    else:
        check(not opts.write, "--write needs --rebuild")
        saved = json.loads(record_file.read_text())
        builds, flags = saved["builds"], saved["rustc_flags"]
        excerpts = bytes.fromhex(source_file.read_text())
    print(HERE.name, DIGEST)
    data = report(builds, excerpts, flags)
    encoded = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if opts.write:
        check(not SHARD.exists(), "refusing to overwrite existing shard")
        record_file.write_text(encoded)
        source_file.write_text(excerpts.hex() + "\n")
        SHARD.write_text(json.dumps(shard(data), indent=2, sort_keys=True) + "\n")
    else:
        check(record_file.read_text() == encoded, "record drift")
        check(bytes.fromhex(source_file.read_text()) == excerpts, "compiler excerpt drift")
        check(json.loads(SHARD.read_text()) == shard(data), "shard drift")
    print("PASS")


if __name__ == "__main__":
    main()
