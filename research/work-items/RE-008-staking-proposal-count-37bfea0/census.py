"""RE-008 #3928. Resolve the proposer count from the filter to all three panic Locations."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-008-staking-row208-3bcbc80/census.py")
check, sha, fields, place = (base[k] for k in ("check", "sha", "fields", "place"))
FLAGS = base["FLAGS"]
FLAGS[6] = "-Ccodegen-units=7"
FLAGS[8] = "-Cllvm-args=-import-instr-limit=120 -inline-threshold=300"
WINDOW_PREFIX = "node115-staking-proposal-count-37bfea0"
START, END = 0x37bfea0, 0x37c015c
CALLER, SITE = 0x3c348b0, 0x3c34c14
UNWRAP, OVERFLOW = 0x64df830, 0x64df520
SLOTS = {UNWRAP: (0x1680c10, "unwrap_failed"), OVERFLOW: (0x1681da0, "panic_const_add_overflow")}
PLAN = [0x646ebd8, UNWRAP, 0x646eb90, OVERFLOW, 0x646aa60, UNWRAP]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["start"] == START and row["end"] == END and row["source_body_sha256"] == bodies_sha
          and row["target_sha256"] == row["placed_sha256"] and len(row["relocations"]) == 6, "window")
    body, doc = [f"research/work-items/{HERE.name}/{k}" for k in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX, component="staking", target="node115", start=START, end=END,
             dependency="rust-core", label="Map::fold counting open proposals for one address (0x37bfea0)",
             evidence=doc, target_body_sha256=row["target_sha256"], source_kind="sysroot-crate rebuild",
             boundary_basis="Complete #115 FDE, rlib STT_FUNC, proposal call, CFI and three Locations",
             source=dict(path=body, encoding="binary", offset=0, length=700, body_sha256=bodies_sha),
             relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={doc: census_sha, body: bodies_sha})


def bounds(src):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp)/"bounds.rs").write_text(src + (HERE/"bounds.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "-Coverflow-checks=yes", "bounds.rs"],
                       cwd=tmp, check=True)
        return subprocess.check_output(["./bounds"], cwd=tmp, text=True).strip()


def build(src):
    fs = base["build"](src)
    entry, = fs["count"]
    edge, = [r for r in fields(entry) if r["kind"] == 4]
    check(entry[3].data()[edge["offset"]-1] == 0xe8 and "4fold" in edge["symbol"], "fold edge")
    tables = {id(o): (o, t) for group in fs.values() for o, t, _, _ in group}
    return base["follow"](fs, entry, edge), tables.values()


def location(node, tables, name, va):
    obj, tab, sym = next((o, t, s) for o, t in tables for s in t.get_symbol_by_name(name) or []
                         if s["st_shndx"] != "SHN_UNDEF")
    loc = obj.get_section(sym["st_shndx"])
    check(sym["st_value"] == 0 and loc.data() == node.read(va, 24), "location")
    ptr, = obj.get_section_by_name(".rela"+loc.name).iter_relocations()
    check(ptr["r_info_type"] == 1 and ptr["r_offset"] == ptr["r_addend"] == 0, "path pointer")
    file = tab.get_symbol(ptr["r_info_sym"])
    path = obj.get_section(file["st_shndx"]).data()
    n, line, col = struct.unpack_from("<QII", loc.data(), 8)
    check(file["st_value"] == 0 and path == node.read(node.relative(va), n)+bytes(1), "path")
    return dict(address=hex(va), record=loc.data().hex(), target_pointer=hex(node.relative(va)),
                path=path[:-1].decode(), line=line, column=col)


def compare(node, frame, src):
    fn, tables = build(src)
    raw, rows = fn[3].data(), fields(fn)
    size = frame["end"] - START
    target = node.read(START, size)
    data = []
    for r, dst in zip(rows, PLAN, strict=True):
        off = r["offset"]
        if dst in SLOTS:
            addr, name = SLOTS[dst]
            check(r["kind"] == 9 and raw[off-2:off] == b"\xff\x15" and name in r["symbol"]
                  and node.relative(dst) == addr, "panic GOT")
        else:
            check(r["kind"] == 2 and raw[off-3:off] == b"\x48\x8d\x3d", "Location PC32")
            data.append(location(node, tables, r["symbol"], dst))
        r["destination"] = hex(dst)
    placed = place(raw, START, size, rows, PLAN)
    check(placed == target, "placement")
    for i in range(len(PLAN)):
        wrong = PLAN.copy()
        wrong[i] += 1
        check(place(raw, START, size, rows, wrong) != target, "shifted edge")
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            linked = place(bad, START, size, rows, PLAN)
        except ValueError as exc:
            check(str(exc) == "field" and any(r["offset"] <= i < r["offset"]+4 for r in rows), "field")
        else:
            check(linked != target, "mutation")
    for bad in (raw[:-1], raw+b"\0"):
        try:
            place(bad, START, size, rows, PLAN)
        except ValueError as exc:
            check(str(exc) == "extent", "extent")
        else:
            raise ValueError("wrong length accepted")
    return dict(**frame, source_offset=0, symbol=fn[2].name, raw=raw.hex(), placed=placed.hex(),
                source_body_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                raw_equal=sum(x == y for x, y in zip(raw, target, strict=True)), locations=data,
                relocations=rows, unwind=base["cfi"](node, frame, fn))


def main():
    node = base["Node"]()
    frames = {r["start"]: r for r in base["eh_frame_records"](node.data)[1]}
    caller = node.read(SITE-2, 26)
    check(CALLER < SITE < frames[CALLER]["end"] and
          caller == bytes.fromhex("31f6e887b2b8ff4839c30f825203000066b913014883f8027643"), "limit")
    src = (HERE/"probe.rs").read_text(encoding="utf-8")
    tests = bounds(src)
    print(tests)
    row = compare(node, frames[START], src)
    check(row == compare(node, frames[START], src), "two builds")
    raw = bytes.fromhex(row["raw"])
    mask = {i for r in row["relocations"] for i in range(r["offset"], r["offset"]+4)}
    def diffs(other):
        return [i for i, (x, y) in enumerate(zip(raw, other, strict=True)) if x != y and i not in mask]
    hits = [hex(a) for a, f in frames.items() if f["end"]-a == len(raw) and not diffs(node.read(a, len(raw)))]
    print(hex(START), row["raw_equal"], "raw", len(raw), "placed, masked hits", hits)
    check(hits == [hex(START)] and diffs(node.read(START+1, len(raw))), "boundary")
    variant = src.replace("prefix: [u32; 25]", "prefix: [u32; 24]").replace("tail: u64", "pad: u32, tail: u64")
    fn, _ = build(variant)
    other = fn[3].data()
    changed = diffs(other)
    check(changed == [0x3d, 0x4a] and [r["offset"] for r in fields(fn)] ==
          [r["offset"] for r in row["relocations"]], "shifted proposer")
    print("Proposer +96", len(other), "bytes, changed offsets", changed)
    for data in row["locations"]:
        print(data["address"], data["path"], data["line"], data["column"])
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = dict(target_sha256=base["NODE"], compiler=compiler, flags=FLAGS+base["RLIB"],
               source_sha256=sha(src.encode()), records=[row], caller=frames[CALLER],
               incoming=[hex(SITE-2), caller.hex()], slots=SLOTS, tests=tests, masked_hits=hits,
               shifted=dict(raw=other.hex(), changes=changed, relocations=fields(fn)))
    for file, buf in [("bodies.bin", raw), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE/file).write_bytes(buf)
        check((HERE/file).read_bytes() == buf, file)
    print(base["NODE"], compiler)
    print("Two builds agree. Byte, extent and edge controls passed.")


if __name__ == "__main__":
    main()
