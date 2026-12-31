"""RE-011 issue 3917: rebuild the node 115 Bridge2 lfd field writer 0x44f9a70, twice.
Compares bytes outside five relocation fields and checks what every field points to on both sides.
Never runs either ELF."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
PROBE = "bridge_lfd_probe"
START, END = 0x44F9A70, 0x44F9BC2
SYMBOL = "_ZN93_$LT$rmp_serde..encode..Compound$LT$W$C$C$GT$$u20$as$u20$serde_core..ser..SerializeStruct$GT$15serialize_field"
# Offset of each rel32 field, the opcode byte before it, the target destination and what both sides must reach.
# Calls name the probe symbol (hash removed); where the flag is True, both callees are FDEs of the same length.
FIELDS = [
    (0x17, 0x05, 0x7D0A10, ("bytes", b"lfd")),
    (0x2D, 0xE8, 0x41C6110, ("call", "_ZN3rmp6encode3str9write_str", False)),
    (0x57, 0xE8, 0x41B0A80, ("call", "_ZN10serde_core3ser10Serializer11collect_str", True)),
    (0xE3, 0xE8, 0x43BD550, ("call", "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$11finish_grow", True)),
    (0x142, 0xE8, 0x43BD910, ("call", "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle", True)),
]
ROWS = [dict(offset=o, width=4, type=4 if op == 0xE8 else 2, addend=-4, target_va=d) for o, op, d, _ in FIELDS]


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = {}
    for name, info, _, _, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            text = names[name:names.index(0, name)].decode()
            out[value] = re.sub(r"17h[0-9a-f]{16}E.*$", "", text), size
    return out


def dest(body, va, off):
    return va + off + 4 + struct.unpack_from("<i", body, off)[0]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = {r["start"]: r for r in eh_frame_records(data, secs)[1]}
    require(fdes[START]["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    for off, op, d, want in FIELDS:
        require(body[off - 1] == op and dest(body, START, off) == d, "target field 0x%x" % off)
        if want[0] == "bytes":
            require(read(data, secs, d, len(want[1])) == want[1], "target literal")
        else:
            require(d in fdes, "target callee 0x%x" % d)
    return body, fdes[START], {d: fdes[d]["end"] - d for _, op, d, _ in FIELDS if op == 0xE8}


def build(path, want, sizes):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / PROBE).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    hits = [a for a, (n, z) in syms.items() if n == SYMBOL and z == len(want)]
    require(len(hits) == 1, "probe function")
    at = hits[0]
    body = read(data, secs, at, len(want))
    for off, op, d, w in FIELDS:
        require(body[off - 1] == op, "probe opcode 0x%x" % off)
        pd = dest(body, at, off)
        if w[0] == "bytes":
            require(read(data, secs, pd, len(w[1])) == w[1], "probe literal")
        else:
            name, size = syms[pd]
            require(name.startswith(w[1]), "probe callee 0x%x" % off)
            require(not w[2] or size == sizes[d], "probe callee size 0x%x" % off)
    return body


def check_archive(archived, fresh, want, report):
    """Check the original raw image and compare both links to the same target."""
    pins = load_registry(ROOT)["evidence_sha256"]
    require(digest(archived) == pins[str((HERE / "body.bin").relative_to(ROOT))], "archived body digest")
    require(digest((HERE / "records.json").read_bytes()) == pins[str((HERE / "records.json").relative_to(ROOT))],
            "archived record digest")
    original = compare(archived, want, ROWS)
    require(original["relocation_qualified"], "archived target comparison")
    pair = compare(fresh, archived, ROWS)
    require(pair["relocation_qualified"], "fresh bytes outside linked fields")
    # build() checks each fresh displacement against that build's linked ELF.
    # Only the archived link can reproduce the recorded raw difference offsets.
    row = report["functions"][hex(START)]
    row["source_body_sha256"] = digest(archived)
    row["comparison"] = original
    return pair


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    want, fde, sizes = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body = build(Path(tmp) / "first", want, sizes)
        require(body == build(Path(tmp) / "second", want, sizes), "build drift")
    masked = {r["offset"] + i for r in ROWS for i in range(4)}
    require(compare(body, want, ROWS)["relocation_qualified"], "bytes differ")
    if not args.write:
        # Linked field values follow the checkout path and the linker, so only they may
        # differ from the committed body.
        kept = (HERE / "body.bin").read_bytes()
        require(len(body) == len(kept) and all(body[o] == kept[o] for o in range(len(kept)) if o not in masked),
                "drift in body.bin")
        body = kept
    result = compare(body, want, ROWS)
    require(result["relocation_qualified"], "committed bytes differ")
    rejected = 0
    for off in [o for o in range(len(want)) if o not in masked][::17]:
        bad = bytearray(want)
        bad[off] ^= 1
        require(not compare(body, bad, ROWS)["relocation_qualified"], "missed mutation")
        rejected += 1
    for k in range(len(ROWS)):
        require(not compare(body, want, ROWS[:k] + ROWS[k + 1:])["relocation_qualified"], "missing mask")
        rejected += 1
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, builds=2, rejected_mutations=rejected,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  profile=toml[toml.index("[profile.release]"):toml.index("[workspace]")].strip(),
                  functions={hex(START): dict(fde=fde, probe_symbol=SYMBOL, body_offset=0, relocations=ROWS,
                                              target_body_sha256=digest(want), source_body_sha256=digest(body),
                                              comparison=result)})
    if not args.write:
        archived = (HERE / "body.bin").read_bytes()
        pair = check_archive(archived, body, want, report)
        print(json.dumps(dict(fresh_sha256=digest(body), fresh_target=result, fresh_archive=pair), sort_keys=True))
        body = archived
    for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + chr(10)).encode()), ("body.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps([1, result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
