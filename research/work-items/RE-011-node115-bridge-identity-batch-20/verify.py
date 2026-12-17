"""Recompile both tracker removals and their entry releases. Only RELA fields are masked."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all",
         "-C", "llvm-args=-import-instr-limit=71"]
CALL = 4
STEP = 0x44d7b10
FREE = ("_rjem_sdallocx", 0x635de30)
RESUME = ("_Unwind_Resume", 0x63f0a50)
ABORT = ("panic_in_cleanup", 0x1680cab)
SET = ("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 0x3935fe0)
MEMCMP = ("memcmp", None)
# Symbol parts and the destinations observed in the target.
SIGNATURES = [("drop_in_place", 0x36d5a80), ("3map7release", 0x393cba0), ("VecDeque$LT$T$C$A$GT$$u20$as", 0x458cd30)]
VOTES = [("drop_in_place", 0x36d42f0), ("3map7release", 0x393b100), ("VecDeque$LT$T$C$A$GT$$u20$as", 0x4590880)]
# Name, symbol parts, start, size, call site, callees.
CASES = [
    ("remove signatures", ["12remove_entry"], 0x3689fd0, 1440, (STEP, 0x44d7e54),
     SIGNATURES + [("Map$LT$K$C$V$GT$6remove", 0x3ce4f30), ("11search_tree", 0x35be980),
                   ("16binary_search_by", 0x45541a0), ("Iterator$GT$4next", 0x37c6450), SET, FREE, RESUME, ABORT]),
    ("remove votes", ["12remove_entry"], 0x36898b0, 1813, (STEP, 0x44d7ea4),
     VOTES + [("Map$LT$K$C$V$GT$6remove", 0x3ce8580), ("16binary_search_by", 0x455b110),
              ("Iterator$GT$4next", 0x37c9b00), SET, MEMCMP, FREE, RESUME, ABORT]),
    ("release signature entry", ["drop_in_place$LT$bridge..hard_quorum..VoteEntry$LT$"], 0x36d5a80, 204, (0x3689fd0, 0x368a536),
     SIGNATURES[1:] + [FREE, RESUME]),
    ("release vote entry", ["drop_in_place$LT$bridge..hard_quorum..VoteEntry$LT$"], 0x36d42f0, 202, (0x36898b0, 0x3689f84),
     VOTES[1:] + [FREE, RESUME]),
]
# The tree iterator panics here when a row would hold a voter.
PANIC, NAME = 0x34affe0, b"attempted to instantiate uninhabited type `hard_quorum_policy::NoVoter`"


def build(tmp):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", tmp, "--lib", "--", *FLAGS],
                   cwd=ROOT, check=True)
    bodies = []
    for path in sorted((tmp / "release/deps").glob("entry_removal_probe.*.rcgu.o")):
        data = path.read_bytes()
        secs = sections(data)
        tables = {s["name"]: data[s["offset"]:s["offset"] + s["size"]] for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
        strings = tables[".strtab"]

        def named(info):
            at, _, _, sec, _, _ = symbols[info >> 32]
            return strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"]

        for section, body in tables.items():
            if section.startswith(".text."):
                rows = [(off, info & 0xffffffff, add, named(info)) for off, info, add in
                        struct.iter_unpack("<QQq", tables.get(".rela" + section, b""))]
                bodies.append((section, body, sorted(rows)))
    return bodies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def table(name):
        return image[secs[name]["offset"]:secs[name]["offset"] + secs[name]["size"]]

    text, base = table(".text"), secs[".text"]["address"]
    dynamic = {}
    for name in (".rela.dyn", ".rela.plt"):
        if name in secs:
            dynamic.update((off, (info, add)) for off, info, add in struct.iter_unpack("<QQq", table(name)))
    dynsym = list(struct.iter_unpack("<IBBHQQ", table(".dynsym")))
    dynstr = table(".dynstr")

    def relative(at):
        return at + 4 + struct.unpack_from("<i", text, at - base)[0]

    # The iterator of the hard voters ends in the panic that names their type.
    for iterator, site in [(0x37c6450, 0x37c6576), (0x37c9b00, 0x37c9bfe)]:
        require(iterator < site < bounds[iterator] and relative(site + 1) == PANIC, "iterator panic edge")
    require(text[PANIC + 1 - base:PANIC + 4 - base] == b"\x48\x8d\x3d", "panic message load")
    at = relative(PANIC + 4)
    home, = [s for s in secs.values() if s["name"] == ".rodata"
             and s["address"] <= at < s["address"] + s["size"]]
    offset = home["offset"] + at - home["address"]
    require(image[offset:offset + len(NAME)] == NAME, "panic message")

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        bodies = build(Path(tmp))

    objects, records, linked = bytearray(), [], {}
    for name, parts, start, size, (caller, site), callees in CASES:
        require(bounds[start] == start + size, "FDE extent")
        require(caller < site < bounds[caller] and text[site - base] == 0xe8 and relative(site + 1) == start,
                "call edge")
        target = text[start - base:start - base + size]
        found = {}
        for section, body, rela in bodies:
            if all(p in section for p in parts) and len(body) == size:
                found[section.split(".llvm.")[0]] = (body, rela)
        (section, (body, rela)), = found.items()
        rows, used = [], set()
        for off, kind, add, symbol in rela:
            (part, dest), = [c for c in callees if c[0] in symbol]
            used.add(part)
            require(add == -4 and body[off:off + 4] == bytes(4), "RELA field")
            seen = relative(start + off)
            if kind == CALL:
                require(body[off - 1] in (0xe8, 0xe9) and seen == dest, "destination " + part)
                require(dest in bounds or dest == RESUME[1], "callee boundary")
                # One compiled symbol stands for one target function throughout.
                key = symbol.removeprefix(".text.").split(".llvm.")[0]
                require(linked.setdefault(key, dest) == dest, "callee identity " + part)
            elif dest is None:
                info, _ = dynamic[seen]
                at = dynsym[info >> 32][0]
                require(dynstr[at:dynstr.index(b"\0", at)] == part.encode(), "import " + part)
            else:
                require(dynamic[seen] == (8, dest), "GOT slot " + part)
            rows.append(dict(offset=off, width=4, kind=kind, addend=add, role=part, observed_destination=seen))
        require(used == {c[0] for c in callees}, "every expected callee")
        key = section.removeprefix(".text.")
        require(linked.setdefault(key, start) == start, "body identity")
        result = compare(body, target, rows)
        require(result["relocation_qualified"] and not result["raw_equal"], "comparison")
        for i in range(len(rows)):
            require(not compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"],
                    "missing relocation undetected")
        masked = {r["offset"] + i for r in rows for i in range(4)}
        flips = sorted({i * (size - 1) // 31 for i in range(32)} - masked)
        for off in flips:
            bad = bytearray(body)
            bad[off] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")
        records.append(dict(name=name, start=start, end=start + size, source_offset=len(objects),
                            source_body_sha256=digest(body), target_sha256=digest(target), relocations=rows,
                            comparison=result, omissions_rejected=len(rows), flips_rejected=flips))
        objects.extend(body)

    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(), records=records)
    for path, data in [(HERE / "bodies.bin", bytes(objects)),
                       (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name + " drift")
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["name"], f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"{c['raw_equal_bytes']}/{c['bytes']} raw, {r['omissions_rejected']} omissions and",
              f"{len(r['flips_rejected'])} flips rejected")


if __name__ == "__main__":
    main()
