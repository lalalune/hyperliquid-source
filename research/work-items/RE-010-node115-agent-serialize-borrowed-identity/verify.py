"""RE-010 #3914: rebuild node #115 <MainAgent as Serialize>::serialize (FDE 0x3be8ff0..0x3be9161) and
<ExtraAgent as Serialize>::serialize (FDE 0x3be97d0..0x3be99aa), both for &mut rmp_serde::Serializer<&mut Vec<u8>>,
twice and compare bytes. Never runs either ELF."""
import argparse
import json
import re
from pathlib import Path
import struct
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from agent_serialize_links import PROBE_SIZES, named_call, replay
from borrowed_object import check_object, save_objects
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
MAP, ARR, STR, NEWTYPE, HEX = 0x3d4f6d0, 0x3d50270, 0x41c6110, 0x41a0380, 0x64e4d08
KIND = dict([(MAP, "13write_map_len"), (ARR, "15write_array_len"), (STR, "9write_str"),
             (NEWTYPE, "24serialize_newtype_struct")])
FUNCS = [
    dict(name="MainAgent", start=0x3be8ff0, end=0x3be9161,
         calls=[(0x3a, MAP), (0x64, ARR), (0x8d, STR), (0xb1, NEWTYPE), (0xdb, STR), (0x11a, STR)],
         got=[0x10f], strings=[(0x80, 0x7ba88c, b"v"), (0x9e, 0x459f78, b"Time"), (0xce, 0x7b9b35, b"a")]),
    dict(name="ExtraAgent", start=0x3be97d0, end=0x3be99aa,
         calls=[(0x47, MAP), (0x71, ARR), (0x9f, STR), (0xb7, STR), (0xea, STR), (0x10f, NEWTYPE), (0x138, STR),
                (0x177, STR)],
         got=[0x16c], strings=[(0x92, 0x7b9b11, b"n"), (0xdd, 0x7ba88c, b"v"), (0xff, 0x459f78, b"Time"),
                               (0x12b, 0x7b9b35, b"a")]),
]
CALLERS = dict(MainAgent=[0x414992f], ExtraAgent=[0x415c7d8, 0x415cafe, 0x415cb98])
SIZE_CONTROL = 16


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def relative(data, secs):
    return dict((va, val) for va, kind, val in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")) if kind == 8)


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def dest(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def check(f, body, start, data, secs, seen, syms=None):
    rel = relative(data, secs)
    calls = {}
    for off, va in f["calls"]:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target call")
        else:
            calls[off] = named_call(syms, d, KIND[va])
        seen.setdefault(va, d)
        require(seen[va] == d, "one callee per target callee")
    got, refs = [], {}
    for off in f["got"]:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == HEX and rel.get(d) == 0x2eabb50, "target GOT slot")
        else:
            section, = [s for s in secs if s["name"] == ".got"]
            require(section["address"] <= d <= section["address"] + section["size"] - 8, "probe GOT section")
            rows = [r for r in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")) if r[0] == d]
            require(d in rel and rows == [(d, 8, rel[d])] and rel[d] in syms, "probe GOT relocation")
            name, size = syms[rel[d]]
            require(re.fullmatch(r"_ZN17hl_l1s_maser_util10to_hex_raw17h[0-9a-f]{16}E", name)
                    and size == 503, "probe GOT target")
            refs[off] = dict(address=d, symbol=name, value=rel[d], size=size)
        got.append(hex(rel[d]))
    for off, va, text in f["strings"]:
        require(body[off - 3:off - 1] == b"\x48\x8d", "lea opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target string address")
        else:
            section, = [s for s in secs if s["name"] == ".rodata"]
            require(section["address"] <= d <= section["address"] + section["size"] - len(text),
                    "probe literal section")
            refs[off] = dict(address=d, literal=text.decode())
        require(read(data, secs, d, len(text)) == text, "literal %r" % text)
    return got if syms is None else dict(start=start, calls=calls, data=refs)


def rows_of(f):
    rows = [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v in f["calls"]]
    rows += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(HEX)) for o in f["got"]]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v, _ in f["strings"]]
    return sorted(rows, key=lambda r: r["offset"])


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = eh_frame_records(data, secs)[1]
    text, = [s for s in secs if s["name"] == ".text"]
    code = data[text["offset"]:text["offset"] + text["size"]]
    taken = set(relative(data, secs).values())
    out, seen = [], dict()
    for f in FUNCS:
        fde, = [r for r in fdes if r["start"] == f["start"]]
        require(fde["end"] == f["end"], "FDE changed")
        body = read(data, secs, f["start"], f["end"] - f["start"])
        require(f["start"] not in taken, "no address-taken slot")
        callers = [text["address"] + m.start() for m in re.finditer(re.escape(b"\xe8"), code)
                   if m.start() + 5 <= len(code)
                   and text["address"] + m.start() + 5 + struct.unpack_from("<i", code, m.start() + 1)[0] == f["start"]]
        if CALLERS[f["name"]] is not None:
            require(callers == CALLERS[f["name"]], "direct callers %r" % callers)
        out.append(dict(body=body, fde=fde, got=check(f, body, f["start"], data, secs, seen), callers=callers))
    require(b"_ExtStru" in read(data, secs, NEWTYPE, 0x40), "callee 0x41a0380 compares the _ExtStruct name")
    return out


def select_borrowed(candidates):
    # The two target writers share four call destinations. The FallibleWriter
    # instance can be first in address order, even at exactly the same extent.
    main, extra = candidates
    require(len(main) == 2 and len(extra) == 1, "borrowed instance counts")

    def calls(f, pair):
        return {va: pair[1]["calls"][off] for off, va in f["calls"]}

    common = calls(FUNCS[1], extra[0])
    require(set(common) == {MAP, ARR, STR, NEWTYPE} and
            all(call["size"] == PROBE_SIZES[hex(va)] for va, call in common.items()), "borrowed helpers")
    hits = [item for item in main if calls(FUNCS[0], item) == common]
    require(len(hits) == 1, "ambiguous borrowed instance")
    return [hits + [item for item in main if item != hits[0]], extra]


def build(path, probe=HERE / "harness", exact=True):
    subprocess.run(CARGO + ["--manifest-path", str(probe / "Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/hl_l1s_maser_bin").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    mark = "$GT$9serialize"
    if not exact:
        return dict((f["name"], sorted(x[1] for v, x in syms.items() if f["name"] + mark in x[0])) for f in FUNCS)
    objects = save_objects(probe, path, data)
    frames = eh_frame_records(data, secs)[1]
    candidates = []
    for f in FUNCS:
        size = f["end"] - f["start"]
        hits = sorted(v for v, x in syms.items() if f["name"] + mark in x[0] and x[1] == size)
        require(len(hits) >= 1, "no %d-byte %s instance" % (size, f["name"]))
        bodies = [read(data, secs, va, size) for va in hits]
        require(all(compare(b, bodies[0], rows_of(f))["relocation_qualified"] for b in bodies),
                "same-size instances differ outside relocation fields")
        links = [check(f, body, va, data, secs, dict(), syms) for va, body in zip(hits, bodies)]
        for va, body, link in zip(hits, bodies, links, strict=True):
            name = syms[va][0]
            link["object"] = check_object(objects[name], name, body, link, data, rows_of(f))
            for address in {va, *(c["address"] for c in link["calls"].values()),
                            *(c["value"] for c in link["data"].values() if "value" in c)}:
                frame, = [r for r in frames if r["start"] == address]
                require(frame["end"] == address + syms[address][1], "linked probe FDE")
        candidates.append(list(zip(bodies, links, strict=True)))
    return [dict(body=items[0][0], instances=len(items), links=[link for _, link in items])
            for items in select_borrowed(candidates)]


def control(tmp):
    probe = HERE / ".control-cgu"
    shutil.rmtree(probe, ignore_errors=True)
    shutil.copytree(HERE / "harness", probe, ignore=shutil.ignore_patterns("target"))
    toml = (probe / "Cargo.toml").read_text()
    require("codegen-units = 3\n" in toml, "harness layout setting")
    (probe / "Cargo.toml").write_text(toml.replace("codegen-units = 3\n", "codegen-units = %d\n" % SIZE_CONTROL))
    try:
        sizes = build(Path(tmp) / "t-cgu", probe, exact=False)
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    return dict(control="l1 codegen-units = %d" % SIZE_CONTROL, serialize_instance_sizes=sizes,
                target_sizes=dict((f["name"], f["end"] - f["start"]) for f in FUNCS))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    captured = target()
    print(json.dumps(dict((f["name"], dict(direct_callers=[hex(c) for c in t["callers"]], got_targets=t["got"]))
                          for f, t in zip(FUNCS, captured)), sort_keys=True))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "first")
        second = build(Path(tmp) / "second")
        require(first == second, "build drift")
        print(json.dumps(dict((f["name"], dict(probe_instances_of_target_size=x["instances"]))
                              for f, x in zip(FUNCS, first)), sort_keys=True))
        if args.controls:
            print(json.dumps(control(tmp), sort_keys=True))
    windows, blob, results = [], b"", []
    for f, mine, t in zip(FUNCS, first, captured):
        rows = rows_of(f)
        body, tbody = mine["body"], t["body"]
        result = compare(body, tbody, rows)
        require(result["relocation_qualified"], "non-relocation difference in " + f["name"])
        rejected = 0
        for off in sorted(set([0, len(tbody) // 4, len(tbody) // 2, 3 * len(tbody) // 4, len(tbody) - 1])):
            if any(r["offset"] <= off < r["offset"] + 4 for r in rows):
                continue
            bad = bytearray(tbody)
            bad[off] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
            rejected += 1
        for k in range(len(rows)):
            if body[rows[k]["offset"]:rows[k]["offset"] + 4] == tbody[rows[k]["offset"]:rows[k]["offset"] + 4]:
                continue
            require(not compare(body, tbody, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
            rejected += 1
        windows.append(dict(name=f["name"], start=hex(f["start"]), end=hex(f["end"]), fde=t["fde"],
                            body_offset=len(blob), relocations=rows, target_got_targets=t["got"],
                            direct_callers=[hex(c) for c in t["callers"]], target_body_sha256=digest(tbody),
                            source_body_sha256=digest(body), comparison=result, rejected_mutations=rejected))
        blob += body
        results.append([f["name"], result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]])
    toml = (HERE / "harness/Cargo.toml").read_text()
    profile = toml[toml.index("[profile.release]"):toml.index("[patch")].strip() + "\n" + \
        toml[toml.index("[profile.release.package"):].strip()
    report = dict(target_sha256=SHA, cargo=CARGO, profile=profile, builds=2,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  windows=windows)
    if args.write:
        for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()), ("body.bin", blob)]:
            path = HERE / name
            path.write_bytes(value)
            require(path.read_bytes() == value, "drift in " + name)
    else:
        replay(HERE, report, blob, [t["body"] for t in captured], [x["links"][0] for x in first])
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
