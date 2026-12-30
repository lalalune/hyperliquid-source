"""RE-011 #3918. Node #115 MessagePack block hash iterators. MIT."""
import argparse
import bisect
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
fixed = runpy.run_path(str(ITEMS / "RE-011-evm-fixed-rmp-3d40650/census.py"))
tx, check, v, q = [fixed[k] for k in ("tx", "check", "v", "q")]
WINDOW_PREFIX = "node115-evm-hashes-"
PLAN = [
    (0x2232A20, 0x275DDBA, 16, 180),
    (0x412BE10, 0x434B185, 4, 225),
    (0x52AD800, 0x518D4AB, 4, 310),
]
VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor"
ALLOCATOR = ITEMS / "RE-011-i3918-evm-logdata-drops-raw-equal-115"


def extern(deps, *names):
    args = ["-L", "dependency=" + str(deps)]
    for name in names:
        path, = deps.glob("lib" + name + "-*.rlib")
        args += ["--extern", name + "=" + str(path)]
    return args


def build(work, test):
    cargo = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j5"]
    sp.run(cargo + ["--manifest-path", fixed["BASE"]/"Cargo.toml", "-p", "evm_ser",
                    "--target-dir", work/"target", "--config",
                    'build.rustflags=["--remap-path-prefix=' + str(ROOT/"src/node115-db/vendor/ruint-1.21.1")
                    + '=' + VENDOR + '/ruint"]'], check=True)
    sp.run(cargo + ["--manifest-path", ALLOCATOR/"Cargo.toml", "-p", "tikv-jemallocator",
                    "--target-dir", work/"jem", "--config", 'profile.release.lto="thin"',
                    "--config", "profile.release.codegen-units=16"], check=True)
    return compile_pairs(work, test)


def compile_pairs(work, test):
    vendor = ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0"
    src = work/"src"
    shutil.copytree(vendor/"src", src)
    shutil.copyfile(vendor/"README.md", work/"README.md")
    path = src/"encode.rs"
    marker = "fn from(se: &Serializer<W, C>) -> Self"
    text = path.read_text(encoding="utf-8")
    check(text.count(marker) == 1, "constructor")
    path.write_text(text.replace(marker, "#[inline(always)] " + marker), encoding="utf-8")
    deps = work/"target/release/deps"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=y"]
    sp.run(rust + ["--crate-name", "rmp_serde", "--crate-type=rlib", "-Cembed-bitcode=yes",
                   "--remap-path-prefix", str(work) + "=" + VENDOR + "/rmp-serde",
                   *extern(deps, "serde", "byteorder", "rmp"), "--out-dir", work, src/"lib.rs"],
           check=True)
    args = rust + extern(deps, "serde", "alloy_primitives") + [
        "--extern", "rmp_serde=" + str(work/"librmp_serde.rlib"),
        *extern(work/"jem/release/deps", "tikv_jemallocator"), HERE/"pair.rs"]
    if test:
        sp.run(args + ["--test", "-o", work/"tests"], check=True)
        log = sp.check_output([work/"tests", "--test-threads=1"]).decode()
        print(*[s for s in log.splitlines() if s.endswith(" ... ok")])
    for start, _, units, threshold in PLAN:
        out = work/hex(start)
        out.mkdir()
        sp.run(args + (["--cfg", "extra_pair"] if start == 0x52AD800 else []) + ["--crate-type=bin", "--emit=obj", "-Ccodegen-units=" + str(units),
                       "-Cllvm-args=-inline-threshold=" + str(threshold),
                       "-Cllvm-args=-import-instr-limit=80", "-Clto=thin", "--out-dir", out],
               check=True)
        yield out


def edges(image):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    starts = sorted(f["start"] for f in fdes)
    hits = {site[0]: [] for site in PLAN}
    base, code = image.text()
    for opcode in (b"\xe8", b"\xe9"):
        i = -1
        while (i := code.find(opcode, i+1)) >= 0 and i+5 <= len(code):
            pc = base + i
            dest = pc + 5 + struct.unpack_from("<i", code, i+1)[0]
            if dest not in hits:
                continue
            parent = starts[bisect.bisect_right(starts, pc)-1]
            f = image.extent(parent)
            check(pc+5 <= f["end"], "caller bounds")
            ins = list(md.disasm_lite(image.read(parent, pc+5-parent), parent))
            check(ins[-1][:3] == (pc, 5, "call" if opcode == b"\xe8" else "jmp"), "edge")
            hits[dest].append(dict(site=hex(pc), parent=hex(parent), end=hex(f["end"]),
                                   raw=code[i-8:i+5].hex(), opcode=ins[-1][2]))
    return hits


def extract(out, size):
    definitions, files, found = {}, {}, []
    for p in sorted(out.glob("pair*.o")):
        data = p.read_bytes()
        elf = tx["ELFFile"](BytesIO(data))
        for name, raw in q.data_symbols(data).items():
            definitions[name] = raw
            files[name] = elf
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if "11collect_seq17" in sym.name and sym["st_size"] == size:
                check(sym["st_info"]["type"] == "STT_FUNC", "symbol type")
                found.append((elf, sym.name, q.object_function(data, sym.name)))
    (elf, symbol, obj), = found
    pos, = [off for off, kind, sec, add in tx["relocations"](elf, ".eh_frame")
            if kind == 2 and sec.name == ".text." + symbol and add == 0]
    eh = elf.get_section_by_name(".eh_frame").data()
    cie = pos - 4 - struct.unpack_from("<I", eh, pos-4)[0]
    check(0 <= cie < pos-8 and eh[cie+4:cie+8] == bytes(4), "CIE link")
    length, = struct.unpack_from("<I", eh, cie)
    check(length >= 8 and cie+length+4 <= pos-8, "CIE bounds")
    for r in obj["relocations"]:
        name = r["object_symbol"]
        if name in definitions:
            raw = definitions[name].hex()
            check(r.setdefault("data", raw) == raw, "conflicting definitions")
    return elf, symbol, obj, definitions, files


def pointers(image, slots, unit, dest, name, data):
    elf, _, _, definitions, files = unit
    if len(data) in (6, 43):
        return []
    check(len(data) in (24, 32, 48), "descriptor length")
    if name in files:
        elf = files[name]
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = elf.get_section(sym["st_shndx"])
        base = sym["st_value"]
    else:
        sec = elf.get_section_by_name(name)
        base = 0
    rel = elf.get_section_by_name(".rela" + sec.name)
    symbols = elf.get_section(rel["sh_link"])
    found = []
    for r in rel.iter_relocations():
        offset = r["r_offset"] - base
        if not 0 <= offset < len(data):
            continue
        check(r["r_info_type"] == 1 and data[offset:offset+8] == bytes(8), "object address")
        val = slots[dest+offset]
        s = symbols.get_symbol(r["r_info_sym"])
        add = r["r_addend"]
        entry = dict(offset=offset, target=hex(val), addend=add, symbol=s.name)
        if len(data) == 24:
            n, line, col = struct.unpack_from("<QII", data, 8)
            path = definitions.get(s.name)
            if path is None:
                path = elf.get_section(s["st_shndx"]).data()[s["st_value"]+add:][:n]
            else:
                path = path[add:add+n]
            expected = {61: "/rmp-serde/src/encode.rs", 64: "/ruint/src/support/serde.rs"}
            check(path == image.read(val, n) == (VENDOR + expected[n]).encode(), "panic file")
            entry.update(path=path.decode(), line=line, column=col)
        else:
            role = {(32,24): "Debug3fmt", (48,24): "write_str", (48,32): "write_char",
                    (48,40): "write_fmt"}[len(data),offset]
            check(role in s.name and add == 0, "vtable symbol")
            entry.update(role=role, extent=image.extent(val))
        found.append(entry)
    check([x["offset"] for x in found] == {24:[0],32:[24],48:[24,32,40]}[len(data)],
          "descriptor relocations")
    return found


def measure(image, refs, slots, plan, unit, offset):
    start, caller, units, threshold = plan
    elf, symbol, obj, _, _ = unit
    check([(r["site"],r["opcode"]) for r in refs[start]] == [(hex(caller),"call")], "caller")
    c = tx["compare"](image, start, obj)
    check(c["data_literals_checked"] == 8, "literals")
    c["symbol_to_target"] = dict(sorted(c["symbol_to_target"].items(), key=lambda p:p[1]))
    body = bytes.fromhex(obj["hex"])
    binding, data = {}, {}
    for r in obj["relocations"]:
        name, i = r["object_symbol"], r["offset"]
        addr, = c["symbol_to_target"][name]
        dest = int(addr,16)
        check(r["addend"] == -4 and body[i:i+4] == bytes(4) and r["width"] == 4, "operand")
        if "data" in r:
            check(r["kind"] == 2, "PC32")
            data[addr] = pointers(image, slots, unit, dest, name, bytes.fromhex(r["data"]))
            continue
        if r["kind"] == 9:
            check(body[i-2:i] == b"\xff\x15", "GOT call")
            dest = slots[dest]
        elif r["kind"] == 4:
            check(body[i-1] == 0xe8, "direct call")
        else:
            check(r["kind"] == 2 and "LowerHex" in name, "format function")
        if name == "_Unwind_Resume":
            check(dest == 0x63F0A50, "PLT")
            binding[addr] = dict(plt=name)
        else:
            binding[addr] = dict(target=hex(dest), extent=image.extent(dest))
    check(len(data) == 6, "data count")
    f = image.extent(start)
    return dict(start=start, end=f["end"], length=len(body), source_offset=offset,
                codegen_units=units, threshold=threshold, source_body_sha256=tx["sha"](body),
                symbol=symbol, comparison=c, xrefs=refs[start], relocations=obj["relocations"],
                target_hex=image.read(start,len(body)).hex(), helpers=binding, descriptors=data,
                unwind=tx["unwind"](elf,symbol,image,f))


def census(image, refs, test=False):
    elf = tx["ELFFile"](BytesIO(image.data))
    slots = {addr:val for addr,info,val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8}
    tx["dynamic"](image)  # Includes the _Unwind_Resume PLT and JUMP_SLOT check.
    rows, bodies = [], bytearray()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        for plan, out in zip(PLAN, build(Path(d),test), strict=True):
            start = plan[0]
            unit = extract(out, image.extent(start)["end"] - start)
            rows.append(measure(image, refs, slots, plan, unit, len(bodies)))
            bodies.extend(bytes.fromhex(unit[2]["hex"]))
            if test:
                wrong = (start, plan[1]+1, *plan[2:])
                try:
                    measure(image, refs, slots, wrong, unit, 0)
                except ValueError as exc:
                    check(str(exc) == "caller", "wrong rejection")
                else:
                    raise ValueError("accepted shifted caller")
        if test:
            print("Rejected shifted callers")
    return dict(target_sha256=v.TARGET_SHA, records=rows), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="foundation", dependency="vendored-crates", target="node115",
                  label=f"MessagePack block hash pair collect_seq ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="sysroot and published-crate rebuild",
                  boundary_basis="Full #115 FDE, field call xrefs, rustc 1.95.0 STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/dep-vendored-crates-06.json"
    doc, owner = [json.loads(p.read_bytes()) for p in (index, shard)]
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == len(PLAN), "registered entries")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


def replay(stored, fresh):
    # A different build root can reorder anonymous constants within a CGU.
    # Permit only one-to-one renaming, keeping data, bindings and reuse exact.
    anon = rb"anon\.[0-9a-f]{32}\.[0-9]+"
    pairs = set(zip(re.findall(anon, stored), re.findall(anon, fresh), strict=True))
    mapping = dict(pairs)
    check(len(mapping) == len(set(mapping.values())) == len(pairs), "anonymous collision")
    renamed = re.sub(anon, lambda m: mapping[m[0]], stored)
    fixed["check_replay"](renamed, fresh, cross_checkout=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    index = {f["start"]: f for f in fdes}
    counts = Counter(f["start"] for f in fdes)
    def extent(a):
        check(counts[a] == 1, "unique FDE " + hex(a))
        return index[a]
    image.extent = extent
    refs = edges(image)
    result, body = census(image, refs, True)
    second, other = census(image, refs)
    check(other == body, "second build body")
    fixed["check_replay"](json.dumps(result).encode(), json.dumps(second).encode())
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", len(row["xrefs"]), "direct edges",
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals_checked"])
        i = row["source_offset"]
        tx["controls"](image, row, body[i:i+row["length"]])
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        stored = (HERE / name).read_bytes()
        if name == "census.json":
            replay(stored, data)
        else:
            check(stored == data, name + " drift")
        print(name, tx["sha"](stored))
    if args.register:
        register()
