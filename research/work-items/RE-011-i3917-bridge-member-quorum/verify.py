"""Static #115 proof for the member share check reached from deposit vote insertion."""
import argparse
import json
import os
from pathlib import Path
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
START, END = 0x41F7C40, 0x41F8034
# ET_REL field -> expected type and exact linked address
FIELDS = {
    0x2A5: (9, 0x64DFB50),
    0x375: (2, 0x451210),
    0x381: (2, 0x450170),
    0x3CC: (2, 0x646EBD8),
    0x3D2: (9, 0x64DF830),
    0x3DB: (2, 0x646AA60),
    0x3E1: (9, 0x64DF830),
    0x3E8: (2, 0x64841F0),
    0x3EE: (9, 0x64DF520),
}
CALLS = {
    0x368D380: (0x368E2DD, {0x368DD41: 0x3687710, 0x368DDE0: 0x3687710}),
    0x3687710: (0x368799E, {0x36878E0: 0x451F3B0, 0x36878EE: START}),
    0x3686FC0: (0x36872BE, {0x36871FA: 0x451F3B0, 0x3687208: START}),
}
PANICS = {
    0x64DF830: ("unwrap_failed", 0x1680C10, b"called `Option::unwrap()` on a `None` value"),
    0x64DF520: ("panic_const_add_overflow", 0x1681DA0, b"attempt to add with overflow"),
}


def build(tmp):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--lib", "--target-dir", str(tmp), "--", "-Csave-temps", "--emit=obj"],
                   cwd=HERE, check=True, env=dict(os.environ, CARGO_HOME=str(tmp / "home")))
    # Resolve each section symbol locally, and follow ThinLTO imports between objects.
    objects = {}
    globals_by_name = {}
    for path in (tmp / "release/deps").glob("bridge_member_quorum-*.rcgu.o"):
        raw = path.read_bytes()
        secs = sections(raw)
        data = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in secs}
        syms = list(struct.iter_unpack("<IBBHQQ", data[".symtab"]))
        strings = data[".strtab"]
        names = []
        for off, info, _, sec, value, _ in syms:
            if sec >= len(secs):
                names.append((None, None, value))
                continue
            sym = strings[off:strings.index(b"\0", off)].decode() or secs[sec]["name"]
            names.append((sym, secs[sec]["name"] if sec else None, value))
            if sec and info >> 4 and sym.startswith("anon."):
                require(sym not in globals_by_name, "duplicate data symbol")
                globals_by_name[sym] = (path, secs[sec]["name"], value)
        objects[path] = data, names

    def relas(path, section):
        data, names = objects[path]
        for off, info, add in struct.iter_unpack("<QQq", data.get(".rela" + section, b"")):
            sym, sec, value = names[info >> 32]
            binding = (path, sec, value) if sec else globals_by_name.get(sym)
            yield off, info & 0xFFFFFFFF, add, sym, binding

    def value_at(binding):
        path, section, offset = binding
        return objects[path][0][section][offset:]

    unit, = [p for p, (data, _) in objects.items() if ".text.members" in data]
    body = objects[unit][0][".text.members"]
    rows = []
    for off, kind, add, sym, binding in relas(unit, ".text.members"):
        row = dict(offset=off, width=4, kind=kind, addend=add, symbol=sym)
        if kind == 2:
            raw = value_at(binding)
            if binding[1] == ".rodata.cst16":
                row["literal"] = raw[:16].hex()
            else:
                require(binding[1].startswith(".data.rel.ro.") and len(raw) == 24, "Location")
                (pos, k, a, _, file_binding), = relas(*binding[:2])
                require((pos, k, a) == (0, 1, 0) and raw[:8] == bytes(8), "Location pointer")
                length, line, col = struct.unpack_from("<QII", raw, 8)
                file = value_at(file_binding)[:length]
                require(len(file) == length and file.startswith(b"/rustc/59807616"), "source file")
                row["location"] = [file.decode(), line, col]
        else:
            require(binding is None, "expected GOT import")
        rows.append(row)
    return body, rows


def linked(body, off, start):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def validate(source, captured, rows):
    require(len(source) == len(captured) == END - START, "FDE extent")
    require([r["offset"] for r in rows] == list(FIELDS), "field coverage")
    for row in rows:
        off = row["offset"]
        kind, dest = FIELDS[off]
        require((row["kind"], row["addend"]) == (kind, -4), "RELA type or addend")
        require(source[off:off+4] == bytes(4), "placed field")
        require(linked(captured, off, START) == dest, "wrong target")
    result = compare(source, captured, rows)
    require(result["relocation_qualified"], "unmatched bytes")
    return result


def audit(raw, source, rows):
    bounds = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    require(bounds[START] == END, "quorum FDE")
    secs = {s["name"]: s for s in sections(raw)}

    def at(sec, va, size):
        s = secs[sec]
        i = va - s["address"]
        require(0 <= i <= s["size"] - size, "outside " + sec)
        pos = s["offset"] + i
        return raw[pos:pos+size]

    def table(sec):
        return at(sec, secs[sec]["address"], secs[sec]["size"])

    dynamic = {slot: (info, add) for slot, info, add in struct.iter_unpack("<QQq", table(".rela.dyn"))}
    callers = []
    for va, (end, calls) in CALLS.items():
        require(bounds[va] == end, "caller extent")
        for site, dest in calls.items():
            code = at(".text", site, 5)
            require(va <= site <= end - 5 and code[0] == 0xE8 and
                    linked(code, 1, site) == dest in bounds, "caller binding")
            callers.append(dict(caller=va, site=site, target=dest, bytes=code.hex()))

    code = at(".text", START, END - START)
    comparison = validate(source, code, rows)
    for r in rows:
        off = r["offset"]
        dest = linked(code, off, START)
        r["observed_destination"] = dest
        if r["kind"] == 9:
            at(".got", dest, 8)
            info, ptr = dynamic[dest]
            if dest in PANICS:
                suffix, entry, message = PANICS[dest]
                require(r["symbol"].endswith(suffix) and info == 8 and ptr == entry in bounds, suffix)
                stub = at(".text", ptr, bounds[ptr] - ptr)
                require(len(stub) == 25 and stub[7:10] == b"\x48\x8d\x3d", "panic lea")
                literal = linked(stub, 10, ptr)
                require(at(".rodata", literal, len(message)) == message, "panic message")
                r["panic_fde"] = ptr
            else:
                offset = struct.unpack_from("<I", table(".dynsym"), (info >> 32) * 24)[0]
                require((info & 0xFFFFFFFF, ptr) == (6, 0) and r["symbol"] == "memcmp"
                        and table(".dynstr")[offset:offset+7] == b"memcmp\0", "GLOB_DAT")
        elif "literal" in r:
            require(at(".rodata", dest, 16).hex() == r["literal"], "vector constant")
        else:
            file, line, column = r["location"]
            info, ptr = dynamic[dest]
            require(info == 8 and at(".rodata", ptr, len(file)) == file.encode(), "Location file")
            require(at(".data.rel.ro", dest + 8, 16) == struct.pack("<QII", len(file), line, column),
                    "Location metadata")

    def reject(target, rel):
        try:
            validate(source, target, rel)
        except ValueError:
            return
        raise AssertionError("corruption accepted")

    for i, row in enumerate(rows):
        reject(code, rows[:i] + rows[i+1:])
        offset = row["offset"]
        other = next(dest for k, dest in FIELDS.values()
                     if k == row["kind"] and dest != row["observed_destination"])
        bad = bytearray(code)
        struct.pack_into("<i", bad, offset, other - START - offset - 4)
        reject(bad, rows)
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        reject(bad, rows)
    return dict(sha256=SHA, callers=callers, records=[dict(
        start=START, end=END, source_offset=0, source_body_sha256=digest(source),
        target_sha256=digest(code), comparison=comparison, relocations=rows,
        flips_rejected=len(code), omissions_rejected=len(rows), redirects_rejected=len(rows))])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="initial comparison before registration")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact digest")
    print(HERE.name, "node115", SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            builds.append(build(Path(tmp)))
    require(builds[0] == builds[1], "rebuild drift")
    body, rows = builds[0]
    report = audit(raw, body, rows)
    report["compiler"] = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(report["compiler"], "two clean offline locked builds agree")
    rec, = report["records"]
    matches = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"
               and w["start"] < END and START < w["end"]]
    if args.write:
        require(not matches, "already covered")
        print("No overlaps before registration")
    else:
        w, = matches
        require((w["start"], w["end"], w["component"]) == (START, END, "bridge")
                and "dependency" not in w and w["target_body_sha256"] == rec["target_sha256"]
                and w["source"]["body_sha256"] == digest(body), "registry drift")
        print("One exact registration without overlaps")
    for path, content in [(HERE / "body.bin", body),
                          (HERE / "records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    c = rec["comparison"]
    print(hex(START), f"{c['raw_equal_bytes']}/{c['bytes']} raw",
          f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA")
    print(len(report["callers"]), "pinned call sites,", len(rows), "verified fields")
    print(rec["flips_rejected"], "flips,", rec["omissions_rejected"], "omissions,",
          rec["redirects_rejected"], "redirects rejected")


if __name__ == "__main__":
    main()
