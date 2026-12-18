"""Rebuild and place the paired response. Reuse the original ELF reader and roles."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.with_name("RE-004-paired-quote-115")
WINDOW_PREFIX = "node115-re004-paired-response-"
VA = 0x3C4A9B0
SIZE = 613
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents


def sha(data):
    return sha256(data).hexdigest()


def measure(directory):
    assert sha((BASE / "census.py").read_bytes()) == "c27985a4d3258b449a4ad92e54bc490456f0f81eedc94ab363ff4aadd631e682"
    reader = runpy.run_path(str(BASE / "census.py"))
    prior = (BASE / "census.json").read_bytes()
    assert sha(prior) == "c7d5672a8c8a67124faa26122e2de38420e8b0a124b534b88a55661a31a3fdb5"
    old = json.loads(prior)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == old["target_sha256"] == DIGEST
    print("RE-004 node #115", DIGEST)
    secs = {s["name"]: s for s in sections(image)}
    fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}

    def read(addr, size, section=".text"):
        s = secs[section]
        delta = addr - s["address"]
        assert 0 <= delta <= delta + size <= s["size"]
        start = s["offset"] + delta
        return image[start:start + size]

    rel = secs[".rela.dyn"]
    slots = {p: a for p, k, a in struct.iter_unpack("<QQq", read(rel["address"], rel["size"], ".rela.dyn"))
             if k == 8}
    for p, k, a in old["relative"]:
        assert k == 8 and slots[p] == a
    for site, code in old["edges"].items():
        assert read(int(site, 16), 6).hex() == code
    assert read(0x3C1175A, 5).hex() == "807c244801" and slots[0x64E9620] == VA
    for loc, suffix, line, col in [(0x6476678, b"l1/src/spot_meta.rs", 590, 25),
                                   (0x6493B30, b"indexmap/src/map.rs", 762, 26)]:
        n, l, c = struct.unpack("<QII", read(loc + 8, 16, ".data.rel.ro"))
        assert (line, col) == (l, c) and read(slots[loc], n, ".rodata").endswith(suffix)

    defs = dict(reader["load"](directory))
    name, = (n for n in defs if "5quote17h" in n)
    code, rows, obj, cie = defs[name]
    f = fdes[VA]
    target = read(VA, SIZE)
    assert len(code) == SIZE and f["end"] == VA + SIZE and f["lsda"] is None
    assert read(f["end"], 11) == b"\xcc"*11 and f["next_index_upper_bound"] == f["end"] + 11
    frame, i32 = reader["frame"], reader["i32"]
    linked = frame(image, f["fde"])
    assert f["fde"] + 8 + i32(linked, 8) == VA and f["fde"] + 4 - i32(linked, 4) == f["cie"]
    assert i32(obj, 12) == SIZE and obj[12:] == linked[12:] and cie == frame(image, f["cie"])
    dests = reader["EXPECTED"][VA]
    assert rows[4]["symbol"] == rows[5]["symbol"] and rows[8]["symbol"] == rows[10]["symbol"]

    def qualify(raw, reference):
        assert reader["place"](VA, raw, rows, reference) == reference

    qualify(code, target)
    stats = compare(code, target, rows)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == 571 and len(rows) == 12
    candidates = [a for a, g in fdes.items() if g["end"] - a == SIZE]
    matches = [a for a in candidates if compare(code, read(a, SIZE), rows)["relocation_qualified"]]
    assert matches == [VA]
    print(hex(VA), "571/613 raw, 565/565 outside 12 fields, 613/613 placed, CFI agrees, no LSDA")
    print("masked hits", len(matches), "of", len(candidates), "equal-size .text FDEs")

    previous = old["records"][hex(VA)]
    assert target.hex() == previous["target"] and previous["fde"] == f
    before = compare(bytes.fromhex(previous["source"]), target, previous["relocations"])
    assert len(before["non_relocation_difference_offsets"]) == 28
    for source, offsets in [(True, range(SIZE)), (False, [r["offset"] for r in rows])]:
        for off in offsets:
            damaged = bytearray(code if source else target)
            damaged[off] ^= 1
            try:
                qualify(damaged, target) if source else qualify(code, damaged)
            except AssertionError:
                continue
            raise ValueError(("mutation accepted", source, off))
    print("prior 28 residual bytes, now zero. Rejected 613 source and 12 destination mutations")
    support = {}
    for row, dest in zip(rows[:5], dests[:5], strict=True):
        sym = row["symbol"].removeprefix(".text.")
        body, refs, _, _ = defs[sym]
        raw = read(dest, fdes[dest]["end"] - dest)
        if dest == reader["SIDE"]:
            assert len(body) == 927 and len(raw) == 991
            assert body.hex() == old["records"][hex(dest)]["source"]
        else:
            assert compare(body, raw, refs)["relocation_qualified"]
            assert body.hex() == old["support"][sym]["source"]
        support[sym] = dict(start=dest, extent=len(raw), compiled=len(body), sha256=sha(body))
        print(hex(dest), len(body), "vs", len(raw), "support only")
    record = dict(start=VA, source_offset=0, end=f["end"], symbol=name, fde=f, cie=cie.hex(),
                  object_frame=obj.hex(), linked_frame=linked.hex(), source_body_sha256=sha(code),
                  target_body_sha256=sha(target), target=target.hex(), relocations=rows,
                  destinations=list(map(hex, dests)), masked_hits=matches, same_size=len(candidates),
                  **stats)
    return code, dict(target_sha256=DIGEST, records=[record], relative=old["relative"],
                      edges=old["edges"], support=support)


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r["start"] == VA and r["end"] == VA + SIZE and r["relocation_qualified"]
    assert r["source_body_sha256"] == bodies_sha
    code, evidence = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    w = dict(id=WINDOW_PREFIX + format(VA, "x"), label="Merge two spot quotes by outcome (0x3c4a9b0)",
             component="assets", target="node115", start=VA, end=VA + SIZE,
             target_body_sha256=r["target_body_sha256"],
             source=dict(path=code, offset=0, length=SIZE, encoding="binary", body_sha256=bodies_sha),
             source_kind="first-party clean-room rebuild",
             boundary_basis="Exact node #115 .text FDE and rustc STT_FUNC, CFI and no LSDA checked",
             evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        assert (HERE / filename).read_bytes() == data
        print(filename, sha(data))
