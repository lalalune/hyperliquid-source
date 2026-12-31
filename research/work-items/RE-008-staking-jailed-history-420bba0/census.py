"""RE-008 #3928. Check the end-block jailed set snapshot and the three caller sites."""
from pathlib import Path
import json
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
lib = runpy.run_path("research/work-items/RE-008-staking-row208-3bcbc80/census.py")
check, sha, fields, follow, place = (lib[k] for k in ("check", "sha", "fields", "follow", "place"))
WINDOW_PREFIX = "node115-staking-jailed-history-420bba0"
START, END = 0x420bba0, 0x420bdc0
LOCATION, UNWRAP = 0x646f278, 0x64df830
PLAN = [0x3926e50, 0x3ce1720, 0x392ea10, 0x3ceb040, 0x392ea10, LOCATION, UNWRAP]
FLAGS = ["--crate-type=bin", "-Csave-temps", "-Clinker=true", "-o", "lib"]
RUST = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check(r["start"] == START and r["end"] == END and r["source_body_sha256"] == bodies_sha
          and r["placed_sha256"] == r["target_sha256"] and len(r["relocations"]) == 7, "row")
    doc, body = [f"research/work-items/{HERE.name}/{f}" for f in ("census.json", "bodies.bin")]
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=START, end=END,
             label="End-block jailed signer history snapshot and retention (0x420bba0)",
             target_body_sha256=r["target_sha256"], evidence=doc,
             source_kind="first-party clean-room Rust rebuild",
             source=dict(path=body, offset=0, encoding="binary", length=END-START, body_sha256=bodies_sha),
             boundary_basis="Complete #115 FDE, rustc STT_FUNC, CFI and call from 0x3c3fb29",
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def location(node, fs, symbol):
    tables = {fn[0]: fn[1] for group in fs.values() for fn in group}
    (obj, table, sym), = [(o, t, s) for o, t in tables.items()
                          for s in t.get_symbol_by_name(symbol) or [] if s["st_shndx"] != "SHN_UNDEF"]
    sec = obj.get_section(sym["st_shndx"])
    rel, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    data = sec.data()
    check(sym["st_value"] == rel["r_offset"] == 0 and sym["st_size"] == 24 and
          data == node.read(LOCATION, 24) and rel["r_info_type"] == 1, "Location")
    ref = table.get_symbol(rel["r_info_sym"])
    off = ref["st_value"] + rel["r_addend"]
    length, line, col = struct.unpack_from("<QII", data, 8)
    path = obj.get_section(ref["st_shndx"]).data()[off:off+length]
    check(node.relative(LOCATION) == 0x4449e9 and node.read(0x4449e9, length) == path
          and path.endswith(b"/alloc/src/collections/btree/map.rs") and (line, col) == (306, 46), "path")
    return dict(raw=data.hex(), file=path.decode(), pointer="0x4449e9", line=line, column=col)


def build(src):
    fs = lib["build"](src, FLAGS)
    entry, = fs["snapshot"]
    edge, = fields(entry)
    fn = follow(fs, entry, edge)
    check("Tracker6record" in fn[2].name, "entry")
    return fs, fn


def compare(node, frames, src):
    fs, fn = build(src)
    raw, target = fn[3].data(), node.read(START, END-START)
    rows = fields(fn)
    names = ["clone_subtree", "6insert", "4drop", "9pop_first", "4drop", "anon.", "unwrap_failed"]
    gaps = {}
    for r, name, dst, p in zip(rows, names, PLAN, (374, 412, 430, 481, 497, 534, 540), strict=True):
        kind, op = {LOCATION: (2, "488d3d"), UNWRAP: (9, "ff15")}.get(dst, (4, "e8"))
        check(r["offset"] == p and r["kind"] == kind and name in r["symbol"] and
              raw[p-len(op)//2:p].hex() == op and
              START+p+4+struct.unpack_from("<i", target, p)[0] == dst, "binding")
        r["destination"] = hex(dst)
        if kind == 4:
            body = follow(fs, fn, r)[3].data()
            gaps[hex(dst)] = dict(object_bytes=len(body), target_bytes=frames[dst]["end"]-dst,
                                   object_sha256=sha(body))
    check(rows[2]["symbol"] == rows[4]["symbol"] and node.relative(UNWRAP) == 0x1680c10, "shared drop/GOT")
    loc = location(node, fs, rows[5]["symbol"])
    placed = place(raw, START, len(target), rows, PLAN)
    check(placed == target and frames[START]["end"] == END and node.read(START+1, len(raw)) != placed, "text")
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            changed = place(bad, START, len(target), rows, PLAN)
        except ValueError as e:
            check(str(e) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in rows), "field")
        else:
            check(changed != target, "mutation")
    for i in range(len(rows)):
        wrong = PLAN.copy()
        wrong[i] += 1
        check(place(raw, START, len(target), rows, wrong) != target, "shift")
    for bad in (raw[:-1], raw + b"\0"):
        try:
            place(bad, START, len(target), rows, PLAN)
        except ValueError as e:
            check(str(e) == "extent", "length")
        else:
            raise ValueError("extent accepted")
    hits = [hex(v) for v, f in frames.items() if f["end"]-v == len(raw)
            and place(raw, v, len(raw), rows, PLAN) == node.read(v, len(raw))]
    check(hex(START) in hits, "placed search")
    return dict(**frames[START], symbol=fn[2].name, source_offset=0, raw=raw.hex(), placed=placed.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                raw_equal=sum(a == b for a, b in zip(raw, target, strict=True)), relocations=rows,
                unwind=lib["cfi"](node, frames[START], fn), location=loc, got="0x1680c10",
                helper_gaps=gaps, same_destinations=hits)


def main():
    node = lib["Node"]()
    frames = {f["start"]: f for f in lib["eh_frame_records"](node.data)[1]}
    check(frames[0x3c3f780]["end"] == 0x3c403f7, "caller")
    sites = {0x3c3fb1f: "498dbe500100004c89e6e872c05c00",
             0x3c3fe0b: "498d86800100004889842498010000",
             0x3c40170: "488bbc2498010000488db42460010000e86b37ccff4983c414"}
    for va, data in sites.items():
        check(node.read(va, len(data)//2).hex() == data, "caller bytes")
    for va, dst in ((0x3c3fb29, START), (0x3c40180, 0x39038f0)):
        check(node.read(va, 5) == b"\xe8"+struct.pack("<i", dst-va-5) and dst in frames, "caller edge")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        exe = str(Path(tmp)/"bounds")
        subprocess.run(RUST+["--test", str(HERE/"bounds.rs"), "-o", exe], check=True)
        log = subprocess.check_output([exe, "--nocapture"], text=True)
        check("cases=17280 wrapped=6480" in log, "boundary cases")
        print("cases=17280 wrapped=6480")
    src = (HERE/"probe.rs").read_text()
    row = compare(node, frames, src)
    check(row == compare(node, frames, src), "two builds")
    raw = bytes.fromhex(row["raw"])
    print(hex(START), "raw", row["raw_equal"], "placed", len(raw), "hits", row["same_destinations"])
    for va, gap in row["helper_gaps"].items():
        print(va, "object", gap["object_bytes"], "target", gap["target_bytes"])
    controls = {}
    for name, alt in [("skip_equality", src.replace("h < due", "h <= due")),
                      ("trim_equality", src.replace("len() > self.max", "len() >= self.max"))]:
        other = build(alt)[1][3].data()
        diffs = [i for i, (x, y) in enumerate(zip(raw, other)) if x != y
                 and not any(r["offset"] <= i < r["offset"]+4 for r in row["relocations"])]
        check(len(other) != len(raw) or diffs, name)
        controls[name] = other.hex()
        print(name, len(other), "first difference", diffs[:1])
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    data = dict(target_sha256=lib["NODE"], compiler=compiler, command=lib["FLAGS"]+FLAGS,
                source_sha256=sha(src.encode()), caller={hex(v): b for v, b in sites.items()},
                records=[row], controls=controls)
    for name, content in (("bodies.bin", raw), ("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name)
    print(lib["NODE"], compiler)
    print("Two builds agree. CFI, data, byte, extent and destination controls passed.")


if __name__ == "__main__":
    main()
