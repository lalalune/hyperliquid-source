"""Rebuild the node 115 deposit membership lookup and follow its actual ELF symbols."""
import argparse
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from byte_progress import compare, digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records
from replaced_rows import ReplacedRows

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Cllvm-args=-import-instr-limit=40", "--emit=obj"]
LOOKUP = 0x3F0E280
MEMCMP = 0x64DFB50
# Field offsets in each ET_REL section, paired with independently reviewed
# target VAs. The source symbol at each edge must itself reproduce that FDE.
GRAPH = {
    LOOKUP: (247, "has_report", {51: 0x35BECA0, 109: 0x45541A0, 129: 0x45544D0, 223: 0x35BE980}),
    0x35BECA0: (376, "search_tree", {223: MEMCMP}),
    0x45541A0: (812, "binary_search_by", dict.fromkeys([80, 232, 390, 544, 749], MEMCMP)),
    0x45544D0: (311, "binary_search_by", {181: MEMCMP, 228: 0x4544F20, 281: 0x4544F20}),
    0x35BE980: (272, "search_tree", {37: MEMCMP}),
    0x4544F20: (440, "binary_search_by", {174: MEMCMP, 386: MEMCMP}),
}


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
           "--lib", "--target-dir", str(tmp), "--", *FLAGS]
    subprocess.run(cmd, check=True, cwd=HERE, env=env)
    objects = {}
    for path in (tmp / "release/deps").glob("bridge_report-*.rcgu.o"):
        raw = path.read_bytes()
        secs = sections(raw)
        data = tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, "nonzero symbol offset")
            name = strings[at:strings.index(b"\0", at)].decode()
            return name or secs[sec]["name"].removeprefix(".text.")

        for section, body in data.items():
            if not section.startswith(".text."):
                continue
            name = section[6:]
            require(name not in objects, "duplicate definition")
            rel = data.get(".rela" + section, b"")
            objects[name] = (body, sorted((off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                                          for off, info, add in struct.iter_unpack("<QQq", rel)))
    return objects


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows):
    size, _, edges = GRAPH[start]
    require(len(code) == len(body) == size, "extent")
    require([r["offset"] for r in rows] == list(edges), "missing or extra field")
    for r in rows:
        off = r["offset"]
        dest = edges[off]
        require(r["kind"] == (9 if dest == MEMCMP else 4) and r["addend"] == -4, "RELA type")
        require(body[off:off+4] == bytes(4), "placed operand")
        if dest != MEMCMP:
            require(body[off-1] == 0xE8, "expected direct call")
        require(destination(code, start, off) == dest, "wrong call or GOT destination")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "instruction mismatch")
    return result


def rejected(*args):
    try:
        validate(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def audit(raw, objects):
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    sec = {s["name"]: s for s in sections(raw)}
    data = tables(raw)

    def text(va, size):
        off = va - sec[".text"]["address"]
        require(0 <= off <= len(data[".text"]) - size, "outside .text")
        return data[".text"][off:off+size]

    got = sec[".got"]
    require(got["address"] <= MEMCMP <= got["address"] + got["size"] - 8, "outside GOT")
    (info, add), = [(i, a) for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if va == MEMCMP]
    name = struct.unpack_from("<I", data[".dynsym"], (info >> 32) * 24)[0]
    require(info & 0xFFFFFFFF == 6 and add == 0 and
            data[".dynstr"][name:name+7] == b"memcmp\0", "memcmp GLOB_DAT")

    require(bounds[0x44D6400] == 0x44D667C, "deposit caller FDE")
    calls = {}
    for site, dest in [(0x44D65AD, LOOKUP), (0x44D65D7, 0x3F0E670), (0x44D660B, 0x3F0E670)]:
        call = text(site, 5)
        require(call[0] == 0xE8 and destination(call, site, 1) == dest in bounds, "caller edge")
        calls[hex(site)] = dict(target=hex(dest), instruction=call.hex())
    branch = text(0x44D65B2, 8)
    require(branch[:4] == bytes.fromhex("84c00f84") and destination(branch, 0x44D65B2, 4)
            == 0x44D666D and text(0x44D6670, 7) == bytes.fromhex("6641c745002e00"), "miss branch")

    names = {LOOKUP: "has_report"}
    records, bodies = [], bytearray()
    for start, (size, role, edges) in GRAPH.items():
        name = names[start]
        require(role in name and bounds[start] == start + size, "unexpected function or FDE")
        body, relocations = objects[name]
        code = text(start, size)
        rows = []
        for off, kind, add, sym in relocations:
            dest = edges[off]
            if dest == MEMCMP:
                require(sym == "memcmp", "wrong import")
            else:
                require(names.setdefault(dest, sym) == sym, "inconsistent source call")
            rows.append(dict(offset=off, width=4, kind=kind, addend=add,
                             symbol=sym, observed_destination=dest))
        result = validate(code, start, body, rows)
        for i, row in enumerate(rows):
            off = row["offset"]
            rejected(code, start, body, rows[:i] + rows[i+1:])
            shifted = bytearray(code)
            # Redirect calls to another real FDE, or a nearby GOT entry.
            other = MEMCMP + 8 if row["kind"] == 9 else LOOKUP
            struct.pack_into("<i", shifted, off, other - start - off - 4)
            rejected(shifted, start, body, rows)
        for i in range(size):
            bad = bytearray(body)
            bad[i] ^= 1
            rejected(code, start, bad, rows)
        records.append(dict(start=start, end=start+size, symbol=name, source_offset=len(bodies),
                            source_body_sha256=digest(body), target_sha256=digest(code),
                            relocations=rows, comparison=result, flips_rejected=size,
                            omissions_rejected=len(rows), redirects_rejected=len(rows)))
        bodies.extend(body)
    require(len(set(names.values())) == len(GRAPH), "aliased helpers")
    return bytes(bodies), dict(sha256=SHA, flags=FLAGS, caller=calls, records=records)


def registry_check(report, before):
    registry = load_registry(ROOT)
    history = ReplacedRows(ROOT, registry)
    evidence = (HERE / "records.json").relative_to(ROOT).as_posix()
    for rec in report["records"]:
        start, end = rec["start"], rec["end"]
        hits = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and start < w["end"]]
        if before and start == LOOKUP:
            require(not hits, "already covered")
            continue
        w, = hits
        require((w["start"], w["end"]) == (start, end) and w["component"] == "bridge", "overlap")
        if not before:
            dep = None if start == LOOKUP else "rust-core" if start == 0x4544F20 else "rust-alloc"
            if start == LOOKUP:
                # Only the lookup was replaced. Keep the five dependency checks on the live rows.
                w = history.pinned(w, lambda row: row["evidence"] == evidence)
            require(w.get("dependency") == dep and w["source"]["body_sha256"] == rec["source_body_sha256"]
                    and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop legacy symbol hashes: they depend on the checkout path, the bodies do not."""
    return re.sub(r"17h[0-9a-f]{16}E", "17h<path-hash>E", text).encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--before", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    print(HERE.name, "node115", SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            builds.append(build(Path(tmp)))
    require(builds[0] == builds[1], "two clean builds disagree")
    bodies, report = audit(raw, builds[0])
    report["compiler"] = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    registry_check(report, args.before)
    for path, content in [(HERE / "bodies.bin", bodies),
                          (HERE / "records.json", stable(json.dumps(report, indent=2) + "\n"))]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print(report["compiler"], "two clean offline locked builds agree")
    for r in report["records"]:
        c = r["comparison"]
        print(hex(r["start"]), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA",
              f"{r['flips_rejected']} flips, {r['omissions_rejected']} omissions,",
              f"{r['redirects_rejected']} redirects rejected")


if __name__ == "__main__":
    main()
