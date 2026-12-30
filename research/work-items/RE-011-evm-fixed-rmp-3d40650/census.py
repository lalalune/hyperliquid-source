"""RE-011 #3918, node #115. Fixed-byte fields on the EVM MessagePack paths. MIT."""
import argparse
import bisect
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
BASE = ITEMS / "RE-011-node115-evm-block-writers/harness"
sys.path.insert(0, str(ROOT / "tools"))
tx = runpy.run_path(str(ITEMS / "RE-011-evm-tx-collect-1768fe0/census.py"))
check, v, q = tx["check"], tx["v"], tx["q"]
WINDOW_PREFIX = "node115-evm-fixed-rmp-"
# For each compiled function, bind the tail edge of an EVM field writer
# and the expected string, SIMD and binary/reserve destinations separately.
PLAN = [
    ("probe", 8, 7, 350, 430, [
        (0x298B760, 0x233AFCC, 0x25E8750, 0x2A31790, 0x25E8220),
        (0x4E2DB40, 0x5B6A56C, 0x57CF860, 0x4EF75A0, 0x57CF4B0)]),
    ("probe", 256, 6, 500, 316, [
        (0x298A920, 0x233B93C, 0x25E8750, 0x2A31790, 0x25E8220),
        (0x4E2E710, 0x5B6A22C, 0x57CF860, 0x4EF75A0, 0x57CF4B0)]),
    ("probe", 32, 3, 350, 511, [
        (0x298BAD0, 0x233A186, 0x25E8BF0, 0x2A31790, 0x231E050),
        (0x3D40650, 0x43CB1B6, 0x41C6610, 0x47358A0, 0x43BD910),
        (0x4E2D940, 0x5B6B4CF, 0x57CF5D0, 0x4EF75A0, 0x5963A10)]),
    ("probe", 256, 3, 720, 543, [
        (0x3D40C60, 0x43CB23A, 0x41C6610, 0x47358A0, 0x43BD910)]),
    ("borrow", 8, 3, 80, 433, [
        (0x3D3F330, 0x43CC36C, 0x41C6110, 0x47358A0, 0x4199E30)]),
    ("borrow", 20, 3, 225, 795, [
        (0x3D40000, 0x44FA6FC, 0x41C6110, 0x47358A0, 0x4199E30)]),
    ("borrow", 32, 3, 225, 285, [
        (0x3D3FA20, 0x43CBF1B, 0x41C6110, 0x47358A0, 0x4199E30)]),
    ("borrow", 256, 3, 225, 290, [
        (0x3D40B30, 0x43CB7BC, 0x41C6110, 0x47358A0, 0x4199E30)]),
]
GOT = {"cache5CACHE": 0x64DFA60, "detect_and_initialize": 0x64DFA68,
       "memset": 0x64DF750, "memcpy": 0x64DF508}


def compile_unit(deps, out, name, width, units, threshold, test=False):
    out.mkdir()
    source = out / (name + ".rs")
    source.write_text((HERE / source.name).read_text(encoding="utf-8").replace("WIDTH", str(width)), encoding="utf-8")
    args = ["rustc", "+1.95.0", "--edition=2021", "-L", "dependency=" + str(deps)]
    for lib in ("serde", "rmp_serde", "const_hex" if name == "borrow" else "alloy_primitives"):
        path, = deps.glob("lib" + lib + "-*.rlib")
        args += ["--extern", lib + "=" + str(path)]
    if test:
        sp.run(args + ["--test", "-o", out/"tests", source], check=True)
        log = sp.check_output([out/"tests", "--test-threads=1"]).decode()
        print(name, width, *[s for s in log.splitlines() if s.endswith(" ... ok")])
    if name != "tests":
        sp.run(args + ["--crate-type=bin", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=y",
                       "-Ccodegen-units=" + str(units), "-Cllvm-args=-inline-threshold=" + str(threshold),
                       "-Clto=thin", "--out-dir", out, source], check=True)


def extract(out, name, size):
    matches, definitions = [], {}
    for file in sorted(out.glob("*.o")):
        data = file.read_bytes()
        elf = tx["ELFFile"](BytesIO(data))
        for key, literal in q.data_symbols(data).items():
            definitions.setdefault(key, []).append(literal)
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] != size:
                continue
            if (sym.name == "fixed" if name == "borrow" else "FixedBytes" in sym.name):
                matches.append((elf, sym.name, q.object_function(data, sym.name)))
    check(len(matches) == 1, f"{out.name} expected one {size}-byte function")
    elf, sym, obj = matches[0]
    # The .eh_frame CIE displacement is object-relative. Validate its
    # destination before allowing a different record order across builds.
    pos, = [off for off, kind, sec, add in tx["relocations"](elf, ".eh_frame")
            if kind == 2 and sec.name == ".text." + sym and add == 0]
    eh = elf.get_section_by_name(".eh_frame").data()
    cie = pos - 4 - struct.unpack_from("<I", eh, pos-4)[0]
    check(0 <= cie < pos-8 and eh[cie+4:cie+8] == bytes(4), "CIE link")
    length, = struct.unpack_from("<I", eh, cie)
    check(length >= 8 and cie+length+4 <= pos-8, "CIE bounds")
    for r in obj["relocations"]:
        if r["kind"] == 2:
            digits, = definitions[r["object_symbol"]]
            check(digits == b"0123456789abcdef" and
                  r.setdefault("data", digits.hex()) == digits.hex(), "hex table")
    return elf, sym, obj


def build(work, test):
    sp.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--manifest-path", BASE/"Cargo.toml", "-p", "evm_ser", "--target-dir", work/"t",
            "-j5"], check=True)
    deps = work/"t/release/deps"
    if test:
        compile_unit(deps, work/"tests", "tests", 0, 0, 0, True)
    for i, (name, width, units, threshold, size, sites) in enumerate(PLAN):
        out = work / f"{name}-{i}"
        compile_unit(deps, out, name, width, units, threshold, test and name == "borrow")
        yield extract(out, name, size)


def dynamic(image):
    elf = tx["ELFFile"](BytesIO(image.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    syms = elf.get_section(dyn["sh_link"])
    slots = {}
    for a, info, add in struct.iter_unpack("<QQq", dyn.data()):
        if a not in GOT.values():
            continue
        if info == 8:
            slots[a] = hex(add)
        else:
            check(info & 0xffffffff == 6 and add == 0, "GLOB_DAT")
            slots[a] = syms.get_symbol(info >> 32).name
    check(slots == {0x64DFA60:"0x6500098", 0x64DFA68:"0x5cadd50",
                    0x64DF750:"memset", 0x64DF508:"memcpy"}, "dynamic bindings")
    return {hex(a): d for a,d in slots.items()}


def edges(image):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    starts = sorted(f["start"] for f in fdes)
    hits = {site[0]: [] for *_, sites in PLAN for site in sites}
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


def measure(image, unit, site, plan, refs, offset):
    elf, symbol, obj = unit
    start, jump, string, simd, other = site
    name, width, units, threshold, size, _ = plan
    f = image.extent(start)
    code = bytes.fromhex(obj["hex"])
    c = tx["compare"](image, start, obj)
    check(c["data_literals"] == [["0x455d40", b"0123456789abcdef".hex()]], "digits")
    check(any(r["site"] == hex(jump) and r["opcode"] == "jmp" for r in refs[start]), "tail")
    role = "6binary" if name == "borrow" else ("write_bin" if size in (430,316) else "do_reserve")
    helpers = {"write_str": string, "encode_ssse3": simd, role: other}
    calls = {}
    for r in obj["relocations"]:
        key, i = r["object_symbol"], r["offset"]
        dest, = c["symbol_to_target"][key]
        check(r["addend"] == -4 and code[i:i+4] == bytes(4) and r["width"] == 4, "operand")
        if r["kind"] == 4:
            label, = [k for k in helpers if k in key]
            check(helpers[label] == int(dest,16) and code[i-1] == 0xe8, "helper")
            calls[hex(start+i-1)] = label
        elif r["kind"] == 9:
            label, = [k for k in GOT if k in key]
            check(GOT[label] == int(dest,16), "GOT")
        else:
            check(r["kind"] == 2 and "data" in r, "unexpected operand")
    check(set(calls.values()) == set(helpers), "callee set")
    return dict(start=start, end=f["end"], length=size, width=width, source=name,
                codegen_units=units, inline_threshold=threshold, symbol=symbol, source_offset=offset,
                source_body_sha256=tx["sha"](code), comparison=c, relocations=obj["relocations"],
                target_hex=image.read(start,size).hex(), calls=calls, xrefs=refs[start],
                helpers={k:image.extent(a) for k,a in helpers.items()},
                unwind=tx["unwind"](elf, symbol, image, f))


def census(image, refs, test=False):
    rows, bodies = [], bytearray()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        for plan, unit in zip(PLAN, build(Path(d), test), strict=True):
            for site in plan[-1]:
                row = measure(image, unit, site, plan, refs, len(bodies))
                rows.append(row)
            bodies.extend(bytes.fromhex(unit[2]["hex"]))
            if test:
                for i, reason in [(1, "tail"), (2, "helper")]:
                    wrong = list(site)
                    wrong[i] += 1
                    try:
                        measure(image, unit, wrong, plan, refs, 0)
                    except ValueError as exc:
                        check(str(exc) == reason, str(exc))
                    else:
                        raise ValueError("accepted " + reason)
        if test:
            print("Rejected shifted tail and string target for each source body")
    return dict(target_sha256=v.TARGET_SHA, slots=dynamic(image), records=rows), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="foundation", dependency="vendored-crates", target="node115",
                  label=f"MessagePack fixed {r['width']}-byte writer ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="sysroot and published-crate rebuild",
                  boundary_basis="Full #115 FDE, field tail xrefs, rustc 1.95.0 STT_FUNC, CFI and literals",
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
    check(len(rows) == sum(len(plan[-1]) for plan in PLAN), "registered entries")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


def check_replay(stored, fresh, *, cross_checkout=False):
    # ThinLTO can vary the numeric promotion suffix in two local builds.
    # Cargo path dependency IDs also affect Rust symbol hashes across roots.
    import re
    patterns = [rb"\.llvm\.[0-9]+"]
    if cross_checkout:
        patterns.extend([rb"17h[0-9a-f]{16}E", rb"anon\.[0-9a-f]{32}"])
    for pattern in patterns:
        pairs = set(zip(re.findall(pattern, stored), re.findall(pattern, fresh), strict=True))
        mapping = dict(pairs)
        check(len(mapping) == len(set(mapping.values())) == len(pairs), "symbol collision")
        stored = re.sub(pattern, lambda m: mapping[m[0]], stored)
    if cross_checkout:
        # tx.unwind already checks the FDE against #115, excluding the
        # object-relative CIE pointer and unplaced PC. Only the former moves.
        ref = rb'("object_fde": "[0-9a-f]{8})[0-9a-f]{8}'
        stored, fresh = [re.sub(ref, rb"\g<1>........", b) for b in (stored, fresh)]
    check(stored == fresh, "census drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    index = {f["start"]: f for f in fdes}
    from collections import Counter
    counts = Counter(f["start"] for f in fdes)
    def extent(a):
        check(counts[a] == 1, "unique FDE " + hex(a))
        return index[a]
    image.extent = extent
    refs = edges(image)
    result, body = census(image, refs, True)
    second, other = census(image, refs)
    check(other == body, "second build body")
    check_replay(json.dumps(result).encode(), json.dumps(second).encode())
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", len(row["xrefs"]), "direct edges",
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals"])
        i = row["source_offset"]
        tx["controls"](image, row, body[i:i+row["length"]])
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        stored = (HERE / name).read_bytes()
        if name == "census.json":
            check_replay(stored, data, cross_checkout=True)
        else:
            check(stored == data, name + " drift")
        print(name, tx["sha"](stored))
    if args.register:
        register()
