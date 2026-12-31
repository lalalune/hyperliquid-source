"""Audit the two collection drops reached from each #115 vote recorder."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-009-node115-abci-maintenance-identity"
sys.path.insert(0, str(PREV))
from dispatch import ROOT, SRC, Target, compare, extract, imports, location, mutations, operands, require, sha


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                    "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j2"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-L", f"dependency={deps}",
           "--extern", f"tikv_jemallocator={jem}", "-Csave-temps", "-Clto=thin"]
    dest = out / "cleanup"
    dest.mkdir(exist_ok=True)
    for f in dest.glob("probe.probe.*.rcgu.o"):
        f.unlink()
    subprocess.run([*cmd, "--crate-name", "probe", HERE / "probe.rs", "--out-dir", dest,
                    "-Ccodegen-units=2", "-Coverflow-checks=off"], cwd=ROOT, check=True)

    # Recheck all four original callers with only the displaced-entry model
    # replaced. Keep the earlier negative records immutable.
    prev = (PREV / "tracker.rs").read_text()
    base = (ROOT / "src/node115-base/src/l1_map.rs").as_posix()
    code = prev[:prev.index("#[allow(dead_code)]")] + f'''#[allow(dead_code)]
#[path = "{base}"]
mod l1_map;
type Old = (l1_map::L1Map<Digest, Block>, l1_map::L1Map<Address, Block>, Digest);
''' + prev[prev.index("type Members"):]
    (out / "votes.rs").write_text(code)
    bridge = out / "libvotes.rlib"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=1", "-Clto=off", "--crate-type=rlib", "--crate-name", "bridge",
                    "-Cembed-bitcode=yes", PREV / "tracker_boundary.rs", "-o", bridge], cwd=ROOT, check=True)
    for mode, kind, _, _ in CALLERS:
        dest = out / ("votes-" + mode + "-" + kind)
        dest.mkdir(exist_ok=True)
        for f in dest.glob("boundary.boundary.*.rcgu.o"):
            f.unlink()
        subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary", out / "votes.rs",
                        "--cfg", mode, "--cfg", kind, "--out-dir", dest, "-Coverflow-checks=yes",
                        "-Ccodegen-units=3", "-Cllvm-args=-import-instr-limit=160"], cwd=ROOT, check=True)


CALLERS = [
    ("live", "l1", 0x27606d0, 0x277d220), ("live", "abci", 0x2760bc0, 0x277d220),
    ("replay", "l1", 0x5afa7f0, 0x5b18960), ("replay", "abci", 0x5afadd0, 0x5b18960),
]


def children(out):
    def section(token):
        return extract(out / "cleanup", token, "probe.probe.*.rcgu.o")
    pair = section("217drop_in_place")
    single = section("100drop_in_place")
    calls = [name.removeprefix(".text.") for _, name in pair[3] if "dying_next" in name]
    require(len(set(calls)) == len(calls) == 2, "two typed iterators")
    return pair, single, *(section(name) for name in calls),


FREE, PANIC, UNWRAP, RESUME = 0x64df4a0, 0x64df4c0, 0x64df830, 0x63f0a50
# Distinct measured placements, ordered as pair, single, two iterator children
# and the two panic locations in the standard library.
SITES = {
    "live": (0x277d220, 0x2777290, 0x24444f0, 0x2448aa0, 0x642fba8, 0x642fc20),
    "replay": (0x5b18960, 0x5b0e600, 0x51dfbc0, 0x51dda90, 0x64a36e8, 0x64a37a8),
}
ROLES = ("vote_entry_drop", "vote_second_map_drop", "iterator_104", "iterator_96")


def link(t, mode, parts, index, raw, placed):
    pair, single, left, right, site1, site2 = SITES[mode]
    it = [FREE]*4 + [site1, UNWRAP, site2, UNWRAP]
    destinations = ([FREE, left, FREE, right, single, RESUME, PANIC], [FREE, right], it, it)
    start = SITES[mode][index]
    native = t.body(start)
    _, symbol, body, fields = parts[index]
    require(len(native) == len(body) == (362, 171, 938, 938)[index], symbol)
    relocs = [r for r, _ in fields]
    comparison = compare(body, native, relocs)
    require(comparison["relocation_qualified"], symbol)
    mutations(t, start, body, native, relocs)
    decoded = operands(t.disassemble(start, native), start, start+len(native))
    require(set(decoded) == {r["offset"] for r in relocs}, "native fields")
    helpers = {single: parts[1][1], left: parts[2][1], right: parts[3][1]}
    got = {FREE: ("_rjem_sdallocx", 0x635de30), UNWRAP: ("unwrap_failed", 0x1680c10),
           PANIC: ("panic_in_cleanup", 0x1680cab)}
    locs = {site1: "navigate.rs:600:48", site2: "navigate.rs:198:39"}
    linked = bytearray(body)
    links = []
    for (r, ref), dest in zip(fields, destinations[index], strict=True):
        off = r["offset"]
        insn, effective = decoded[off]
        row = dict(offset=off, instruction=hex(insn.address), source_symbol=ref, effective_va=hex(dest))
        require(effective == dest and r["addend"] == -4, row)
        if dest in helpers:
            require(r["kind"] == 4 and ref.removeprefix(".text.") == helpers[dest], row)
        elif dest in got:
            name, callee = got[dest]
            require(r["kind"] == 9 and name in ref and t.relative[dest] == callee, row)
            row["callee"] = hex(callee)
        elif dest in locs:
            require(r["kind"] == 2 and ".data.rel.ro." in ref and location(t, dest) == locs[dest], row)
            row["location"] = locs[dest]
        else:
            require(dest == RESUME and r["kind"] == 4 and imports(t)[dest] == ref == "_Unwind_Resume", row)
        struct.pack_into("<i", linked, off, dest + r["addend"] - (start+off))
        links.append(row)
    require(linked == native, "placed bytes")
    if index == 0:
        wrong = bytearray(linked)
        off = fields[1][0]["offset"]
        struct.pack_into("<i", wrong, off, right - 4 - (start+off))
        require(wrong != native and compare(wrong, native, relocs)["relocation_qualified"], "wrong iterator")
    role = ROLES[index]+"_"+mode
    result = dict(role=role, start=start, end=start+len(body), symbol=symbol,
                  source_offset=len(raw), source_length=len(body), source_body_sha256=sha(body),
                  target_body_sha256=sha(native), relocations=relocs, links=links,
                  comparison=comparison, placed_sha256=sha(linked))
    print(role, hex(start), len(body), "raw", comparison["raw_equal_bytes"], "RELA", len(fields),
          "placed equal", sha(linked))
    raw.extend(body)
    placed.extend(linked)
    return result


def audit(out, write):
    t = Target()
    print("node #115", sha(t.data))
    parts = children(out)
    raw, placed, negatives = bytearray(), bytearray(), bytearray()
    records, rejected = [], []
    for mode, kind, start, destination in CALLERS:
        native = t.body(start)
        sites = [hex(i.address) for i in t.disassemble(start, native)
                 if i.mnemonic == "call" and i.op_str == hex(destination)]
        require(len(sites) == 2 and destination == SITES[mode][0], "caller pair")
        _, sym, body, fields = extract(out / ("votes-"+mode+"-"+kind), "6record17h")
        require((len(native), len(body)) == ((1260, 1256) if mode == "live" else (1491, 1455)),
                "caller extent changed, require new comparison")
        rejected.append(dict(mode=mode, kind=kind, start=start, end=start+len(native),
                             target_body_sha256=sha(native), calls=sites, destination=hex(destination),
                             source_symbol=sym, source_length=len(body), source_offset=len(negatives),
                             source_body_sha256=sha(body), status="extent-mismatch",
                             fields=[dict(r, symbol=s) for r, s in fields]))
        print(mode, kind, hex(start), "caller rejected", len(body), "native", len(native), sites)
        negatives.extend(body)
    for mode in SITES:
        for i in range(4):
            records.append(link(t, mode, parts, i, raw, placed))
    print("Rejected opcode mutations and swapped iterator placements, checked changed destinations.")
    report = dict(target_sha256=sha(t.data), records=records, rejected_callers=rejected)
    for name, data in (("bodies.bin", raw), ("placed.bin", placed), ("rejected.bin", negatives),
                       ("compiled.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())):
        file = HERE / name
        if write:
            file.write_bytes(data)
        require(file.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reuse", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
