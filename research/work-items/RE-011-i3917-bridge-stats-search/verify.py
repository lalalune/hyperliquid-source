"""Static #115 stats-path searches, using the existing locked Rust lookup probe."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.with_name("RE-011-i3917-bridge-deposit-report")
sys.path.insert(0, str(PROBE))
import verify as probe
from byte_progress import compare, digest, load_registry, require
from fde_extents import eh_frame_records
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TREE, FLAT, GOT = 0x4D38B00, 0x57F96F0, 0x64DFB50
SEARCHES = {TREE: (272, 223, [37]), FLAT: (812, 109, [80, 232, 390, 544, 749])}
CALLS = {
    0x54A9C70: (0x54B66A2, {0x54B3E09: 0x5AFEDF0}),
    0x54B66B0: (0x54C2AE8, {0x54C03D3: 0x5AFF7C0}),
    0x5AFEDF0: (0x5AFF7BD, {0x5AFEE24: 0x4DE2A50, 0x5AFEF73: 0x53758A0}),
    0x5AFF7C0: (0x5B0018D, {0x5AFF7F4: 0x4DE15E0, 0x5AFF943: 0x53758A0}),
    0x53758A0: (0x5375F9C, {0x5375972: TREE, 0x53759E0: FLAT,
                          0x5375B8E: TREE, 0x5375BF7: FLAT, 0x5375E86: 0x5B75FB0}),
}


def check(start, code, body, rows):
    size, _, fields = SEARCHES[start]
    require(len(code) == len(body) == size, "wrong FDE length")
    require([r["offset"] for r in rows] == fields, "wrong fields")
    for r in rows:
        off = r["offset"]
        require((r["kind"], r["symbol"], r["width"], r["addend"]) == (9, "memcmp", 4, -4),
                "expected memcmp GOTPCREL")
        require(body[off:off+4] == bytes(4), "placed field")
        require(probe.destination(code, start, off) == GOT, "wrong GOT")
    result = compare(body, code, rows)
    require(result["relocation_qualified"], "code mismatch")
    return result


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def call(code, site, dest):
    require(code[0] == 0xE8 and probe.destination(code, site, 1) == dest, "bad call")


def audit(raw, objects, before):
    fdes = {f["start"]: f["end"] for f in eh_frame_records(raw)[1]}
    sec = {s["name"]: s for s in sections(raw)}
    data = probe.tables(raw)

    def read(va, size, name=".text"):
        offset = va - sec[name]["address"]
        require(0 <= offset <= len(data[name]) - size, "VA outside section")
        return data[name][offset:offset+size]

    read(GOT, 8, ".got")
    info, add = next((i, a) for va, i, a in struct.iter_unpack("<QQq", data[".rela.dyn"]) if va == GOT)
    name = struct.unpack_from("<I", data[".dynsym"], (info >> 32) * 24)[0]
    require((info & 0xFFFFFFFF, add, data[".dynstr"][name:name+7]) == (6, 0, b"memcmp\0"), "GLOB_DAT")
    calls = {}
    for start, (end, sites) in CALLS.items():
        require(fdes[start] == end, "caller extent")
        for site, dest in sites.items():
            require(start <= site <= end - 5 and dest in fdes, "edge outside FDEs")
            code = read(site, 5)
            call(code, site, dest)
            redirected = b"\xe8" + struct.pack("<i", (TREE if dest != TREE else FLAT) - site - 5)
            rejected(call, redirected, site, dest)
            calls[hex(site)] = dict(caller=hex(start), destination=hex(dest), bytes=code.hex())

    registry = load_registry(ROOT)["windows"]
    records, bodies = [], bytearray()
    for start, (size, field, offsets) in SEARCHES.items():
        require(fdes[start] == start + size, "search extent")
        # Follow a real source call in the lookup probe to identify the specialization.
        symbol, = [name for off, kind, add, name in objects["has_report"][1]
                   if (off, kind, add) == (field, 4, -4)]
        require(("search_tree" if start == TREE else "binary_search_by") in symbol, "role")
        body, relas = objects[symbol]
        code = read(start, size)
        rows = [dict(offset=o, width=4, kind=k, addend=a, symbol=n, observed_destination=GOT)
                for o, k, a, n in relas]
        result = check(start, code, body, rows)
        for i in range(size):
            corrupt = bytearray(body)
            corrupt[i] ^= 1
            rejected(check, start, code, corrupt, rows)
        for i, off in enumerate(offsets):
            rejected(check, start, code, body, rows[:i] + rows[i+1:])
            wrong = bytearray(code)
            struct.pack_into("<i", wrong, off, GOT + 8 - start - off - 4)
            rejected(check, start, wrong, body, rows)
        w, = [w for w in registry if w["target"] == "node115" and
              w["start"] < start + size and start < w["end"]]
        require((w["component"], w["start"], w["end"], w["target_body_sha256"]) ==
                ("bridge", start, start + size, digest(code)), "overlap")
        if not before:
            require(w.get("dependency") == "rust-alloc" and
                    w["source"]["body_sha256"] == digest(body) and
                    w["evidence"] == str((HERE / "records.json").relative_to(ROOT)), "registration")
        records.append(dict(start=start, end=start+size, symbol=symbol, source_offset=len(bodies),
                            source_body_sha256=digest(body), target_sha256=digest(code),
                            relocations=rows, comparison=result))
        bodies.extend(body)
        print(hex(start), result["raw_equal_bytes"], "raw matches of", size,
              result["equal_non_relocation_bytes"], "fixed matches",
              size, "flips rejected,", len(rows), "omissions and redirects rejected each")
    print(len(calls), "direct calls validated, alternate FDE destinations rejected")
    return bytes(bodies), dict(sha256=SHA, calls=calls, records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == SHA, "artifact hash")
    print(HERE.name, SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    builds = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            builds.append(probe.build(Path(tmp)))
    require(builds[0] == builds[1], "rebuild drift")
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
          "two clean offline locked builds agree")
    bodies, report = audit(raw, builds[0], args.before)
    for path, content in [(HERE / "bodies.bin", bodies),
                          (HERE / "records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode())]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    print("Overlap and registry checks passed", "before" if args.before else "after", "reclassification")


if __name__ == "__main__":
    main()
