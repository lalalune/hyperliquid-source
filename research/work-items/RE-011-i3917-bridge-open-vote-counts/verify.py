"""Rebuild three node 115 open vote counters and compare them with every field checked."""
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
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-Csave-temps", "-Cllvm-args=-import-instr-limit=60",
         "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
PC32, PLT, GOT = 2, 4, 9
TREE_NEXT = 0x37C7030
SUM_LOCATION, FILTER_LOCATION = 0x6487748, 0x6487A00
ADD_PANIC, SUB_PANIC = 0x64DF520, 0x64DF848
SLOTS = {ADD_PANIC: 0x1681DA0, SUB_PANIC: 0x1681E40}
# Probe entry point that calls the counter: counter, component, caller and call
# site in the target, outer tree step, ring search and tree search.
COUNTERS = {
    "count_epoch_votes": (0x4352850, "bridge", 0x368B9D0, 0x368C01E, 0x37CA060, 0x4552770, 0x35BD570),
    "count_epoch_signatures": (0x4353290, "bridge", 0x368E2E0, 0x368E91F, 0x37CA060, 0x45521D0, 0x35BD940),
    "count_jail_votes": (0x4353610, "l1-shared", 0x368FA30, 0x368FF9F, 0x37C6BF0, 0x4552BA0, 0x35BDA30),
}
CALLEES = sorted({at for c in COUNTERS.values() for at in (c[2], *c[4:])} | {TREE_NEXT} | set(SLOTS.values()))


def fields(name):
    """Ordered fields: type, address of the named object or slot, symbol fragment.

    Reviewed in the target disassembly. Every addend is -4.
    """
    *_, outer, ring, tree = COUNTERS[name]
    return [
        (PLT, outer, "btree..map..Iter"),
        (PLT, TREE_NEXT, "btree..map..Iter"),
        (PLT, ring, "16binary_search_by"),
        (PLT, TREE_NEXT, "btree..map..Iter"),
        (PLT, tree, "btree6search"),
        (PC32, SUM_LOCATION, "Lanon."),
        (GOT, ADD_PANIC, "24panic_const_add_overflow"),
        (PC32, FILTER_LOCATION, "Lanon."),
        (GOT, SUB_PANIC, "24panic_const_sub_overflow"),
    ]


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def locations(secs, data, syms):
    """Panic locations of one object: section to (file, line, column)."""
    found = {}
    for sec in secs:
        name = sec["name"]
        fields = list(struct.iter_unpack("<QQq", data.get(".rela" + name, b"")))
        if not name.startswith(".data.rel.ro..Lanon.") or sec["size"] != 24 or len(fields) != 1:
            continue
        (at, info, add), = fields
        _, _, _, text, start, _ = syms[info >> 32]
        word, length, line, column = struct.unpack("<QQII", data[name])
        if at or info & 0xFFFFFFFF != 1 or word or not 0 < text < len(secs):
            continue
        found[name] = (data[secs[text]["name"]][start + add:][:length], line, column)
    return found


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects, places = {}, {}
    for path in (tmp / "release/deps").glob("bridge_open_vote_counts.bridge_open_vote_counts.*.rcgu.o"):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, data = sections(raw), tables(raw)
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]
        places.update(locations(secs, data, syms))

        def symbol(index):
            at, _, _, sec, value, _ = syms[index]
            require(value == 0, "nonzero symbol offset")
            return strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"].removeprefix(".text.")

        for at, info, _, sec, value, _ in syms:
            name = strings[at:strings.index(b"\0", at)].decode()
            if info & 15 != 2 or not sec or not ("7sat_sum" in name or name in COUNTERS):
                continue
            section = secs[sec]["name"]
            require(value == 0 and section == ".text." + name, "function symbol inside a section")
            require(name not in objects, "duplicate definition")
            objects[name] = (data[section], sorted(
                (off, info & 0xFFFFFFFF, add, symbol(info >> 32))
                for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b""))))
    return objects, places


def destination(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate(code, start, body, rows, expected):
    require(len(code) == len(body), "extent")
    require(len(rows) == len(expected), "missing or extra field")
    for row, (kind, at, _) in zip(rows, expected):
        off = row["offset"]
        require((row["kind"], row["addend"]) == (kind, -4), "RELA type")
        require(body[off:off+4] == bytes(4), "placed operand")
        if kind == PLT:
            require(body[off-1] == code[off-1] == 0xE8, "expected direct call")
        require(destination(code, start, off) == at, "wrong destination")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "instruction mismatch")
    return result


def rejected(*args):
    try:
        validate(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def audit(raw, built):
    objects, panics = built
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    for slot, function in SLOTS.items():
        require(relative[slot] == function and function in bounds, "GOT slot")
    bodies, records, places = b"", [], {}
    for entry, (start, component, caller, site, *_) in COUNTERS.items():
        # The counters differ only in their callees, so the entry point that
        # calls each one tells them apart, as the caller does in the target.
        name, = {sym for _, kind, _, sym in objects[entry][1] if "7sat_sum" in sym}
        require(caller <= site < bounds[caller], "call site outside the caller")
        require(read(site, 1) == b"\xe8" and destination(read(site, 5), site, 1) == start, "target caller")
        body, relocations = objects[name]
        code, expected = read(start, bounds[start] - start), fields(entry)
        require(len(relocations) == len(expected), "field count")
        rows = []
        for (off, kind, addend, sym), (_, at, role) in zip(relocations, expected):
            require(role in sym, "unexpected source symbol")
            require(places.setdefault(sym, at) == at, "one symbol for two addresses")
            rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                             observed_destination=destination(code, start, off)))
        for address in (SUM_LOCATION, FILTER_LOCATION):
            source, = {r["symbol"] for r in rows if r["observed_destination"] == address}
            _, length, line, column = struct.unpack("<QQII", read(address, 24))
            require(panics[source] == (read(relative[address], length), line, column), "panic location")
        result = validate(code, start, body, rows, expected)
        for i, row in enumerate(rows):
            rejected(code, start, body, rows[:i] + rows[i+1:], expected)
            shifted = bytearray(code)
            struct.pack_into("<i", shifted, row["offset"], struct.unpack_from("<i", code, row["offset"])[0] + 8)
            rejected(shifted, start, body, rows, expected)
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            rejected(code, start, bad, rows, expected)
        rejected(code, start, body[:-1], rows, expected)
        records.append(dict(start=start, end=bounds[start], component=component, symbol=name,
                            source_offset=len(bodies), source_body_sha256=digest(body),
                            target_sha256=digest(code), relocations=rows, comparison=result))
        bodies += body
    require(len({r["symbol"] for r in records}) == len(records), "one counter for two callers")
    return bodies, dict(sha256=SHA, flags=FLAGS, records=records)


def registry_check(report, before):
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    for rec in report["records"]:
        hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
        if before:
            require(not hits, "already covered")
            continue
        w, = hits
        orig = w
        while isinstance(orig, dict) and orig["source"]["body_sha256"] != rec["source_body_sha256"] and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], rec["component"]), "overlap")
        require(orig["source"]["body_sha256"] == rec["source_body_sha256"]
                and w["target_body_sha256"] == rec["target_sha256"], "registration drift")
    print("Registry check passed", "before" if before else "after", "registration")


def stable(text):
    """Drop symbol and constant hashes, which depend on the checkout path."""
    text = re.sub(r"anon\.[0-9a-f]{32}\.(\d+)", r"anon.<path-hash>.\1", text)
    text = re.sub(r"\.llvm\.\d+", ".llvm.<path-hash>", text)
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
