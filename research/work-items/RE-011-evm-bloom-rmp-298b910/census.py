"""RE-011 #3918. Owned MessagePack bloom writers, node #115. MIT."""
import argparse
import bisect
import struct
from collections import Counter
import json
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT / "research/work-items/RE-011-evm-fixed-rmp-3d40650"
fixed = runpy.run_path(str(BASE / "census.py"))
tx, v, check = fixed["tx"], fixed["v"], fixed["check"]
WINDOW_PREFIX = "node115-evm-bloom-rmp-"
SITES = [
    (0x298B910, 0x233AECA, 0x25E8BF0, 0x2A31790, 0x231E050, 0x25E80C0),
    (0x4E2E400, 0x5B6883A, 0x57CF5D0, 0x4EF75A0, 0x5963A10, 0x57CF350),
]


def build(test):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        work = Path(d)
        sp.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                "--manifest-path", fixed["BASE"]/"Cargo.toml", "-p", "evm_ser",
                "--target-dir", work/"target", "-j5"], check=True)
        deps = work/"target/release/deps"
        if test:
            fixed["compile_unit"](deps, work/"tests", "tests", 0, 0, 0, True)
        args = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--emit=obj",
                "-Copt-level=3", "-Coverflow-checks=y", "-Ccodegen-units=8",
                "-Cllvm-args=-inline-threshold=180", "-Cllvm-args=-import-instr-limit=150",
                "-Clto=thin", "-L", "dependency=" + str(deps)]
        for lib in ("serde", "rmp_serde", "alloy_primitives"):
            path, = deps.glob("lib" + lib + "-*.rlib")
            args += ["--extern", lib + "=" + str(path)]
        sp.run(args + ["--out-dir", work, HERE/"probe.rs"], check=True)
        return fixed["extract"](work, "probe", 440)


def edges(image):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    starts = sorted(f["start"] for f in fdes)
    hits = {site[0]: [] for site in SITES}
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


def measure(image, unit, site, refs):
    elf, symbol, obj = unit
    start, tail, string, simd, reserve, header = site
    helpers = {"write_str":string, "encode_ssse3":simd, "do_reserve":reserve, "write_bin_len":header}
    c = tx["compare"](image, start, obj)
    check(c["data_literals"] == [["0x455d40", b"0123456789abcdef".hex()]], "hex alphabet")
    check([(r["site"],r["opcode"]) for r in refs[start]] == [(hex(tail),"jmp")], "tail")
    body = bytes.fromhex(obj["hex"])
    calls, got = {}, {}
    for r in obj["relocations"]:
        key, i = r["object_symbol"], r["offset"]
        dest, = c["symbol_to_target"][key]
        check(r["addend"] == -4 and body[i:i+4] == bytes(4) and r["width"] == 4, "operand")
        if r["kind"] == 4:
            name, = [k for k in helpers if k in key]
            check(int(dest,16) == helpers[name] and body[i-1] == 0xe8, "helper binding")
            calls[hex(start+i-1)] = name
        elif r["kind"] == 9:
            name, = [k for k in fixed["GOT"] if k in key]
            check(fixed["GOT"][name] == int(dest,16), "slot binding")
            got[hex(start+i)] = name
        else:
            check(r["kind"] == 2 and "data" in r, "operand kind")
    check(set(calls.values()) == set(helpers) and set(got.values()) == set(fixed["GOT"])
          and len(obj["relocations"]) == 9, "reference set")
    f = image.extent(start)
    return dict(start=start, end=f["end"], length=len(body), width=256, source_offset=0,
                source_body_sha256=tx["sha"](body), symbol=symbol, comparison=c, xrefs=refs[start],
                target_hex=image.read(start,len(body)).hex(), relocations=obj["relocations"],
                calls=calls, got=got, helpers={k:image.extent(a) for k,a in helpers.items()},
                unwind=tx["unwind"](elf, symbol, image, f))


def census(image, refs, test=False):
    unit = build(test)
    records = [measure(image, unit, s, refs) for s in SITES]
    if test:
        for i, reason in [(1,"tail"), (5,"helper binding")]:
            wrong = list(SITES[0])
            wrong[i] = SITES[1][i]
            try:
                measure(image, unit, wrong, refs)
            except ValueError as exc:
                check(str(exc) == reason, str(exc))
                print("reject", reason)
            else:
                raise ValueError("accepted " + reason)
    return dict(target_sha256=v.TARGET_SHA, slots=fixed["dynamic"](image), records=records), bytes.fromhex(unit[2]["hex"])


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
    check(len(rows) == len(SITES), "registered entries")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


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
    fixed["check_replay"](json.dumps(result).encode(), json.dumps(second).encode())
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
            fixed["check_replay"](stored, data, cross_checkout=True)
        else:
            check(stored == data, name + " drift")
        print(name, tx["sha"](stored))
    if args.register:
        register()
