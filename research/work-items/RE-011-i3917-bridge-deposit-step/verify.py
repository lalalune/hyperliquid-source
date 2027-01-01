"""Rebuild the node 115 deposit vote step and compare it with its map searches."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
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
FLAGS = ["-Csave-temps", "-Crelocation-model=pie", "-Cllvm-args=-import-instr-limit=40", "--emit=obj"]
STEP, REPORTED, VOTE, MEMCMP = 0x44D6400, 0x3F0E280, 0x3F0E670, 0x64DFB50
TREE, RING, SLICE = 0x35BE700, 0x4556720, 0x45450E0
# Symbol fragment and ordered destinations, reviewed in the target disassembly.
GRAPH = {
    STEP: ("4step12vote_deposit", [TREE, RING, REPORTED, VOTE, VOTE]),
    TREE: ("search_tree", [MEMCMP]),
    RING: ("binary_search_by", [MEMCMP, SLICE, SLICE]),
    SLICE: ("binary_search_by", [MEMCMP, MEMCMP]),
}
WRAPPERS = {REPORTED: "5calls8reported", VOTE: "5calls4vote"}


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects = {}
    for path in sorted((tmp / "release/deps").glob("bridge_deposit_step-*.rcgu.o")):
        raw = path.read_bytes()
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, "nonzero symbol offset")
            name = strings[at:strings.index(b"\0", at)].decode()
            return name or secs[sec]["name"].removeprefix(".text.")

        # Merged identical functions are aliases: several symbols name one section.
        # A symbol inside a section would be a partial body, so only offset zero counts.
        for at, info, _, sec, value, _ in syms:
            if info & 15 != 2 or not secs[sec]["name"].startswith(".text."):
                continue
            require(value == 0, "function symbol inside a section")
            name, section = strings[at:strings.index(b"\0", at)].decode(), secs[sec]["name"]
            require(name not in objects, "duplicate definition")
            objects[name] = (data[section], sorted(
                (off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b""))))
    return objects


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows):
    edges = GRAPH[start][1]
    require(len(code) == len(body), "extent")
    require(len(rows) == len(edges), "missing or extra field")
    for row, dest in zip(rows, edges):
        off = row["offset"]
        require((row["kind"], row["addend"]) == (9 if dest == MEMCMP else 4, -4), "RELA type")
        require(body[off:off+4] == bytes(4), "placed operand")
        if dest != MEMCMP:
            require(body[off-1] == code[off-1] == 0xE8, "expected direct call")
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
    sec, data = {s["name"]: s for s in sections(raw)}, tables(raw)
    (info, add), = [(i, a) for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if va == MEMCMP]
    name = struct.unpack_from("<I", data[".dynsym"], (info >> 32) * 24)[0]
    require(info & 0xFFFFFFFF == 6 and add == 0 and
            data[".dynstr"][name:name+7] == b"memcmp\0", "memcmp GLOB_DAT")
    names = {STEP: next(iter([n for n in objects if GRAPH[STEP][0] in n]))}
    require(len([n for n in objects if GRAPH[STEP][0] in n]) == 1, "one step instance")
    records, bodies = [], bytearray()
    for start, (role, edges) in GRAPH.items():
        name = names[start]
        require(role in name, "unexpected source function")
        body, relocations = objects[name]
        off = start - sec[".text"]["address"]
        code = data[".text"][off:off + bounds[start] - start]
        require(len(relocations) == len(edges), "field count")
        rows = []
        for (off, kind, addend, sym), dest in zip(relocations, edges):
            if dest == MEMCMP:
                require(sym == "memcmp", "wrong import")
            else:
                require(dest in bounds and names.setdefault(dest, sym) == sym, "inconsistent source call")
                require(WRAPPERS.get(dest, "") in sym, "wrong tracker call")
            rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym, observed_destination=dest))
        result = validate(code, start, body, rows)
        for i, row in enumerate(rows):
            rejected(code, start, body, rows[:i] + rows[i+1:])
            shifted = bytearray(code)
            other = MEMCMP + 8 if row["kind"] == 9 else STEP
            struct.pack_into("<i", shifted, row["offset"], other - start - row["offset"] - 4)
            rejected(shifted, start, body, rows)
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            rejected(code, start, bad, rows)
        rejected(code, start, body[:-1], rows)
        records.append(dict(start=start, end=bounds[start], symbol=name, source_offset=len(bodies),
                            source_body_sha256=digest(body), target_sha256=digest(code),
                            relocations=rows, comparison=result))
        bodies.extend(body)
    require(len(set(names.values())) == len(names), "one symbol for two functions")
    return bytes(bodies), dict(sha256=SHA, flags=FLAGS, records=records)


def registry_check(report, before):
    registry = load_registry(ROOT)
    history = ReplacedRows(ROOT, registry)
    evidence = (HERE / "records.json").relative_to(ROOT).as_posix()
    windows = [w for w in registry["windows"] if w["target"] == "node115"]
    for rec in report["records"]:
        hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
        if rec["start"] == STEP and before:
            require(not hits, "already covered")
            continue
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], "bridge"), "overlap")
        if rec["start"] == STEP:
            # Check any newer placement against node 115 before comparing our unlinked body.
            w = history.pinned(w, lambda row: row["evidence"] == evidence)
            require(w["source"]["body_sha256"] == rec["source_body_sha256"]
                    and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop legacy symbol hashes, which depend on the checkout path."""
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
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as a, tempfile.TemporaryDirectory(dir=ROOT / "work") as b:
        with ThreadPoolExecutor(2) as pool:
            first, second = pool.map(build, (Path(a), Path(b)))
    require(first == second, "two clean builds disagree")
    bodies, report = audit(raw, first)
    report["compiler"] = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    registry_check(report, args.before)
    for path, content in [(HERE / "bodies.bin", bodies),
                          (HERE / "records.json", stable(json.dumps(report, indent=2) + "\n"))]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print(report["compiler"], "two clean offline locked builds agree")
    for r in report["records"]:
        c, n = r["comparison"], len(r["relocations"])
        print(hex(r["start"]), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"rejected {c['bytes']} flips, {n} omissions, {n} redirects, 1 truncation")


if __name__ == "__main__":
    main()
