"""Recompile both quorum checks and follow their calls into the hard voter iterators."""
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
FLAGS = ["-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
PC32, CALL, GOT = 2, 4, (9, 41, 42)
ROOTS = [("11hard_quorum", 0x3686d90, 554), ("11hard_quorum", 0x36872c0, 529)]
# Start: size and role of the functions this packet adds.
NEW = {
    0x3686d90: (554, "quorum check over signatures"),
    0x36872c0: (529, "quorum check over votes"),
    0x37c6450: (316, "next hard voter with a signature"),
    0x37c9b00: (276, "next hard voter without a value"),
    0x34affe0: (19, "panic for a hard voter row"),
}
# Bodies that also match but belong to other packets.
KNOWN = {0x392ffe0, 0x3935fe0, 0x35c1c20, 0x35c1cf0}
# Callees this build does not reproduce. Only their addresses are checked.
OPEN = {0x36c7f70, 0x451e6e0, 0x451d640, 0x63f0a50}
IMPORTS = {"memcmp", "memmove", "memcpy"}
SLOTS = {"_rjem_sdallocx": 0x64df4a0, "_rjem_malloc": 0x64df480, "_rjem_rallocx": 0x64df580,
         "_rjem_realloc": 0x64df588, "_rjem_mallocx": 0x64df590, "7raw_vec12handle_error": 0x64df498,
         "16panic_in_cleanup": 0x64df4c0, "9panicking5panic": 0x64df730, "9panicking9panic_fmt": 0x64df6b8,
         "6option13unwrap_failed": 0x64df830, "9panicking14panic_nounwind": 0x64e1f18}


def build(tmp):
    """Text bodies with relocations, data sections by symbol, and merged text symbols."""
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", tmp, "--lib", "--", *FLAGS],
                   cwd=ROOT, check=True)
    bodies, data, merged = {}, {}, {}
    for path in sorted((tmp / "release/deps").glob("quorum_check_probe.*.rcgu.o")):
        raw = path.read_bytes()
        secs = sections(raw)
        tables = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
        strings = tables[".strtab"]

        def named(index):
            at, _, _, sec, _, _ = symbols[index]
            return strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"]

        def rela(section):
            return sorted((off, info & 0xffffffff, add, plain(named(info >> 32))) for off, info, add in
                          struct.iter_unpack("<QQq", tables.get(".rela" + section, b"")))

        for section, body in tables.items():
            if section.startswith(".text."):
                bodies.setdefault(plain(section), []).append((body, rela(section)))
            elif section.startswith((".rodata.", ".data.rel.ro.")):
                data[plain(section)] = (body, rela(section))
        for index, (_, _, _, sec, value, _) in enumerate(symbols):
            if 0 < sec < len(secs) and value == 0 and secs[sec]["name"].startswith(".text."):
                merged[plain(named(index))] = plain(secs[sec]["name"])
            if 0 < sec < len(secs) and value == 0 and secs[sec]["name"].startswith((".rodata.", ".data.rel.ro.")):
                data[plain(named(index))] = data[plain(secs[sec]["name"])]
    return bodies, data, merged


def plain(name):
    for prefix in (".text.unlikely.", ".text."):
        name = name.removeprefix(prefix)
    return name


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

    def at(va, size):
        home, = [s for s in secs.values() if s["address"] and s["name"] != ".bss"
                 and s["address"] <= va and va + size <= s["address"] + s["size"]]
        start = home["offset"] + va - home["address"]
        return image[start:start + size]

    dynamic = {off: (info, add) for name in (".rela.dyn", ".rela.plt") if name in secs
               for off, info, add in struct.iter_unpack("<QQq", table(name))}
    dynsym = list(struct.iter_unpack("<IBBHQQ", table(".dynsym")))
    dynstr = table(".dynstr")

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        bodies, data, merged = build(Path(tmp))

    def constant(name, va):
        """A panic text, or a source location: text, length, line, column."""
        body, rela = data[name]
        if not rela:
            require(at(va, len(body)) == body, "constant " + name)
            return
        (off, _, add, text), = rela
        require(off == 0 and add == 0 and len(body) == 24 and at(va + 8, 16) == body[8:], "location " + name)
        info, pointer = dynamic[va]
        path = data[text][0]
        require(info == 8 and at(pointer, len(path)).rstrip(b"\0") == path.rstrip(b"\0"), "location path " + name)

    paired, matched, notes = {}, {}, set()

    def check_slot(symbol, va):
        info, add = dynamic[va]
        if symbol in IMPORTS:
            name = dynsym[info >> 32][0]
            require(dynstr[name:dynstr.index(b"\0", name)] == symbol.encode(), "import " + symbol)
            return symbol
        part, = [p for p in SLOTS if symbol.endswith(p)]
        require(SLOTS[part] == va and info == 8, "GOT slot " + part)
        return part

    def visit(symbol, start):
        symbol = merged.get(symbol, symbol)
        if start in OPEN:
            notes.add(start)
            return
        if (symbol, start) in matched:
            return
        require(start in NEW or start in KNOWN, "unexpected callee " + hex(start))
        # One compiled symbol stands for one target function throughout.
        require(paired.setdefault(symbol, start) == start, "identity " + symbol)
        size = bounds[start] - start
        target = at(start, size)
        for body, rela in bodies[symbol]:
            rows = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rela]
            if len(body) == size and compare(body, target, rows)["equal_non_relocation_bytes"] == \
                    compare(body, target, rows)["non_relocation_bytes"]:
                break
        else:
            require(False, "no matching body for " + hex(start))
        matched[symbol, start] = (body, target, rows)
        for row, (off, kind, add, name) in zip(rows, rela):
            seen = start + off + 4 + struct.unpack_from("<i", target, off)[0]
            require(add == -4 and body[off:off + 4] == bytes(4), "RELA field")
            row["observed_destination"] = seen
            if kind == CALL:
                require(body[off - 1] in (0xe8, 0xe9), "call opcode")
                row["role"] = "call"
                visit(name, seen)
            elif kind in GOT:
                row["role"] = check_slot(name, seen)
            else:
                require(kind == PC32, "relocation kind")
                row["role"] = "constant"
                constant(name, seen)

    for part, start, size in ROOTS:
        require(bounds[start] == start + size, "root extent")
        symbol, = {s for s, found in bodies.items() if part in s and "10has_quorum17" in s
                   and any(len(body) == size for body, _ in found)}
        visit(symbol, start)
    starts = {start for _, start in matched}
    require(starts == set(NEW) | KNOWN, "walk coverage")
    require(len(matched) == len(starts), "two compiled symbols for one target function")
    require(notes == OPEN, "open callees")

    objects, records = bytearray(), []
    where = {start: value for (_, start), value in matched.items()}
    for start, (size, name) in NEW.items():
        body, target, rows = where[start]
        require(len(body) == size, "size " + hex(start))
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
        ["rustc", "+1.95.0", "--version"], text=True).strip(),
        also_matched=sorted(KNOWN), address_only=sorted(OPEN), records=records)
    for path, content in [(HERE / "bodies.bin", bytes(objects)),
                          (HERE / "records.json", (json.dumps(report, indent=1) + "\n").encode())]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["name"], f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"{c['raw_equal_bytes']}/{c['bytes']} raw, {r['omissions_rejected']} omissions and",
              f"{len(r['flips_rejected'])} flips rejected")
    print("total", sum(len(r["relocations"]) for r in records), "relocations,",
          sum(len(r["flips_rejected"]) for r in records), "flips,", len(objects), "bytes")


if __name__ == "__main__":
    main()
