"""Rebuild the two node 115 statistics steps and compare them with every field checked."""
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
FLAGS = ["-Csave-temps", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all"]
PC32, PLT, GOT = 2, 4, 9
POP, FINISH = 0x57F2610, 0x53758A0
HASH, FIND, ENTRY, OR_DEFAULT = 0x4EF4560, 0x4EFF000, 0x4DC7930, 0x4DA4470
DYING_NEXT, DROP_TREE, RESUME = 0x51DC470, 0x5242510, 0x63F0A50
FINISH_LOCATION, NEXT_LOCATION = 0x64BC8A8, 0x64A3718
FRONT_LOCATION, INDEX_LOCATION = 0x64A2068, 0x649E930
MEMCMP, UNWRAP, BOUNDS, IN_CLEANUP = 0x64DFB50, 0x64DF830, 0x64DF620, 0x64DF4C0
# Probe entry point that calls the step: step, its caller and the call site in
# the target, and the retain function for its closure.
STEPS = {
    "prune_first": (0x5AFEDF0, 0x54A9C70, 0x54B3E09, 0x4DE2A50),
    "prune_second": (0x5AFF7C0, 0x54B66B0, 0x54C03D3, 0x4DE15E0),
}
CALLEES = [POP, FINISH, HASH, FIND, ENTRY, OR_DEFAULT, DYING_NEXT, DROP_TREE, 0x4DE2A50, 0x4DE15E0]
# File suffix, line and column in the target. The source location must be the
# same, except for the call of our own finish step.
PLACES = {
    FINISH_LOCATION: (b"l1/src/bridge2.rs", 477, 60),
    NEXT_LOCATION: (b"btree/navigate.rs", 534, 47),
    FRONT_LOCATION: (b"btree/navigate.rs", 161, 36),
    INDEX_LOCATION: (b"src/map.rs", 820, 30),
}


def fields(retain):
    """Ordered fields: type, address of the named object or slot, symbol fragment.

    Reviewed in the target disassembly. Every addend is -4.
    """
    return [
        (PLT, retain, "6retain"),
        (PLT, POP, "11pop_expired"),
        (PC32, FINISH_LOCATION, "anon."),
        (PLT, POP, "11pop_expired"),
        (PLT, FINISH, "12finish_votes"),
        (PLT, HASH, "4hash"),
        (PLT, FIND, "4find"),
        (PLT, ENTRY, "5entry"),
        (PLT, OR_DEFAULT, "10or_default"),
        (GOT, MEMCMP, "memcmp"),
        (PC32, FINISH_LOCATION, "anon."),
        (PLT, DYING_NEXT, "10dying_next"),
        (PC32, NEXT_LOCATION, "anon."),
        (GOT, UNWRAP, "13unwrap_failed"),
        (PC32, NEXT_LOCATION, "anon."),
        (GOT, UNWRAP, "13unwrap_failed"),
        (PC32, FRONT_LOCATION, "anon."),
        (GOT, UNWRAP, "13unwrap_failed"),
        (PC32, INDEX_LOCATION, "anon."),
        (GOT, BOUNDS, "18panic_bounds_check"),
        (PLT, DROP_TREE, "ops..drop..Drop"),
        (PLT, RESUME, "_Unwind_Resume"),
        (GOT, IN_CLEANUP, "16panic_in_cleanup"),
    ]


def tables(raw):
    return {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in sections(raw)}


def locations(secs, data, syms):
    """Panic locations of one object: section or symbol to (file, line, column)."""
    found = {}
    for sec in secs:
        name = sec["name"]
        fields = list(struct.iter_unpack("<QQq", data.get(".rela" + name, b"")))
        if not re.match(r"\.data\.rel\.ro\.(\.L)?anon\.", name) or sec["size"] != 24 or len(fields) != 1:
            continue
        (at, info, add), = fields
        _, _, _, text, start, _ = syms[info >> 32]
        word, length, line, column = struct.unpack("<QQII", data[name])
        if at or info & 0xFFFFFFFF != 1 or word or not 0 < text < len(secs):
            continue
        found[name] = found[name.removeprefix(".data.rel.ro.")] = (data[secs[text]["name"]][start + add:][:length], line, column)
    return found


def build(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "-j4", "--offline", "--locked", "--release",
                    "--lib", "--target-dir", str(tmp), "--", *FLAGS], check=True, cwd=HERE, env=env)
    objects, places = {}, {}
    for path in (tmp / "release/deps").glob("bridge_statistics_prune.bridge_statistics_prune.*.rcgu.o"):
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
            if info & 15 != 2 or not sec or not ("13prune_expired" in name or name in STEPS):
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


def imports(raw, data):
    """GOT slot to imported symbol name."""
    names = {}
    for table in (".rela.dyn", ".rela.plt"):
        for slot, info, _ in struct.iter_unpack("<QQq", data[table]):
            if info & 0xFFFFFFFF in (6, 7):
                at, = struct.unpack_from("<I", data[".dynsym"], 24 * (info >> 32))
                names[slot] = data[".dynstr"][at:data[".dynstr"].index(b"\0", at)].decode()
    return names


def audit(raw, built):
    objects, panics = built
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    secs, data = sections(raw), tables(raw)

    def read(va, size):
        sec, = [s for s in secs if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]]
        return raw[sec["offset"] + va - sec["address"]:][:size]

    relative = {va: a for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if i == 8}
    names = imports(raw, data)
    require(all(relative[slot] in bounds for slot in (UNWRAP, BOUNDS, IN_CLEANUP)), "GOT slot")
    require(len({relative[slot] for slot in (UNWRAP, BOUNDS, IN_CLEANUP)}) == 3, "distinct panics")
    require(names[MEMCMP] == "memcmp", "memcmp slot")
    stub = read(RESUME, 6)
    require(stub[:2] == b"\xff\x25", "import stub")
    require(names[RESUME + 6 + struct.unpack_from("<i", stub, 2)[0]] == "_Unwind_Resume", "unwinder stub")
    for address, place in PLACES.items():
        word, length, line, column = struct.unpack("<QQII", read(address, 24))
        file = read(relative[address], length)
        require(file.endswith(place[0]) and (line, column) == place[1:], "target location")
    bodies, records = b"", []
    for entry, (start, caller, site, retain) in STEPS.items():
        # The steps differ in the field offsets of their context and in their
        # retain function. The entry point tells them apart, as the caller does
        # in the target.
        name, = {sym for _, _, _, sym in objects[entry][1]}
        require(caller <= site < bounds[caller], "call site outside the caller")
        require(read(site, 1) == b"\xe8" and destination(read(site, 5), site, 1) == start, "target caller")
        body, relocations = objects[name]
        code, expected = read(start, bounds[start] - start), fields(retain)
        require(len(relocations) == len(expected), "field count")
        rows, places = [], {}
        for (off, kind, addend, sym), (_, at, role) in zip(relocations, expected):
            require(role in sym, "unexpected source symbol")
            require(places.setdefault(sym, at) == at, "one symbol for two addresses")
            rows.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym,
                             observed_destination=destination(code, start, off)))
        require(len(places) == len({r["observed_destination"] for r in rows}), "one address for two symbols")
        for address, (file, line, column) in PLACES.items():
            source, = {r["symbol"] for r in rows if r["observed_destination"] == address}
            if address == FINISH_LOCATION:
                require(panics[source][0].endswith(b"probe.rs"), "location of the finish step")
                continue
            found = panics[source]
            require(found[0].endswith(file) and found[1:] == (line, column), "panic location")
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
        records.append(dict(start=start, end=bounds[start], component="bridge", symbol=name,
                            source_offset=len(bodies), source_body_sha256=digest(body),
                            target_sha256=digest(code), relocations=rows, comparison=result))
        bodies += body
    require(len({r["symbol"] for r in records}) == len(records), "one step for two callers")
    return bodies, dict(sha256=SHA, flags=FLAGS, records=records)


def registry_check(report, before):
    registry = load_registry(ROOT)
    windows = [w for w in registry["windows"] if w["target"] == "node115"]
    for start in CALLEES:
        require(len([w for w in windows if w["start"] == start]) == 1, "callee without a window")
    for rec in report["records"]:
        hits = [w for w in windows if w["start"] < rec["end"] and rec["start"] < w["end"]]
        if before:
            require(not hits, "already covered")
            continue
        w, = hits
        require((w["start"], w["end"], w["component"]) == (rec["start"], rec["end"], rec["component"]), "overlap")
        # A later packet may replace the row with a better body, checked here against node 115.
        w = ReplacedRows(ROOT, registry).pinned(w, lambda r: r["evidence"].startswith(f"research/work-items/{HERE.name}/"),
                                                same=("id", "target", "start", "end", "target_body_sha256"))
        require(w["source"]["body_sha256"] == rec["source_body_sha256"]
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
                          (HERE / "records.json", stable(json.dumps(report, indent=2, sort_keys=True) + "\n"))]:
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
