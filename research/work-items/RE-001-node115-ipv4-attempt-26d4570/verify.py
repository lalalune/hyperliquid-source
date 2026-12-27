"""RE-001 #3926. Rebuild the base Ipv4Addr attempt FDE 0x26d4570 (parse the second String of a pair as an Ipv4Addr into anyhow::Result) and compare the whole #115 FDE."""
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha

PLT32, GOTPCREL = 4, 9
PAIR_SLOT, SDALLOCX_SLOT = 0x64e0b48, 0x64df4a0
SLOTS = {
    PAIR_SLOT: 0x1562670,
    SDALLOCX_SLOT: 0x635de30,
}
START, SIZE = 0x26d4570, 233
CALLERS = (0x26a1f94, 0x26a2092)
ANYHOW = "src/node115-base/vendor/anyhow-1.0.86"
BUILDS = {"out": [["cargo", "+1.95.0", "build", "-q", "--release", "--offline"]]}
RUSTFLAGS = "-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Awarnings"

PAIR = ("dep4pair", GOTPCREL, PAIR_SLOT)
FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX_SLOT)
PARSE = ("read_ipv4_addr", PLT32, 0x167ccb0)
FROM = ("anyhow..Error$GT$4from", PLT32, 0x2a02610)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)

ROLE = ("base Ipv4Addr attempt: let (_, s) = <(String, String) producer>(); "
        "Ok(s.parse::<Ipv4Addr>()?) as anyhow::Result<Ipv4Addr>")
FUNCTIONS = [
    ("out", ROLE, r"^_ZN2ip7attempt", START, SIZE, [PAIR, FREE, PARSE, FROM, FREE, FREE, RESUME]),
]


def imported(target, slot):
    table, dynsym, names = (target.sections[n] for n in (".rela.dyn", ".dynsym", ".dynstr"))
    symbol, = [info >> 32 for va, info, _ in struct.iter_unpack(
        "<QQq", target.image[table["offset"]:table["offset"] + table["size"]])
        if va == slot and info & 0xffffffff == 6]
    at = names["offset"] + struct.unpack_from("<I", target.image, dynsym["offset"] + 24 * symbol)[0]
    return target.image[at:target.image.index(b"\0", at)].decode()


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        src = tmp / "src"
        shutil.copytree(HERE / "source", src)
        manifest = src / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace("ANYHOW", str(ROOT / ANYHOW)))
        if edit:
            path = src / edit[0]
            text = path.read_text()
            check(text.count(edit[1]) == 1, f"control edit match in {edit[0]}")
            path.write_text(text.replace(edit[1], edit[2]))
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "t"), RUSTFLAGS=RUSTFLAGS)
        results = {}
        for name, commands in BUILDS.items():
            for cmd in commands:
                subprocess.run(cmd, check=True, cwd=src, env=env, stderr=subprocess.DEVNULL)
            results[name] = [p.read_bytes() for p in sorted((tmp / "t/release/deps").glob("ip-*.ip.*.rcgu.o"))]
        return results


def find_symbol(objects, pattern, size):
    matches = []
    for obj in objects:
        for name, kind, index, value, found in obj.syms:
            if kind == 2 and index and value == 0 and found == size and re.search(pattern, name):
                matches.append((obj, name, index))
    check(len(matches) == 1, (pattern, size, len(matches)))
    return matches[0]


def analyze(target, objects, role, pattern, start, size, edges):
    actual = target.body(start)
    check(len(actual) == size, (hex(start), "whole FDE", len(actual), size))
    obj, symbol, index = find_symbol(objects, pattern, size)
    body = obj.body(index)
    linked = bytearray(body)
    fields, sites = [], []
    try:
        rels = list(obj.relocs(index))
    except KeyError:
        rels = []
    for (want, kind, dest), (off, typ, add, sym, *_) in zip(edges, rels, strict=True):
        check(typ == kind and add == -4 and body[off:off+4] == bytes(4) and want in sym,
              (hex(start), "RELA field", want, sym, typ, kind))
        struct.pack_into("<i", linked, off, dest + add - start - off)
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=want, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, (hex(start), "prediction"))
    masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
    for pos in range(size):
        changed = bytearray(actual)
        changed[pos] ^= 1
        accepted = compare(body, changed, fields)["relocation_qualified"]
        check(accepted == (pos in masked) and changed != linked, (hex(start), pos, "corruption control"))
    return dict(
        start=start,
        end=start + size,
        role=role,
        symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
        source_body_sha256=sha(body),
        target_body_sha256=sha(actual),
        prediction_sha256=sha(linked),
        comparison=result,
        relocations=fields,
        sites=sites,
    ), body


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    for site in CALLERS:
        call = target.read(".text", site, 5)
        check(call[0] == 0xE8 and site + 5 + struct.unpack("<i", call[1:])[0] == START, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()}, direct_callers=[hex(s) for s in CALLERS])


def rebuild(target, edit=None):
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    records, code = [], b""
    for name, *unit in FUNCTIONS:
        record, body = analyze(target, objects[name], *unit)
        records.append(record | {"source_offset": len(code), "build": name})
        code += body
    return records, code


def control(target, base):
    edit = ("src/main.rs", "let (_, b) = dep::pair();", "let (b, _) = dep::pair();")
    objects = {name: [Object(blob) for blob in files] for name, files in build(edit=edit).items()}
    actual = target.body(START)
    matches = [(obj.body(idx), name) for obj in objects["out"] for name, kind, idx, val, sz in obj.syms
               if kind == 2 and idx and val == 0 and re.search(FUNCTIONS[0][2], name)]
    check(len(matches) == 1 and matches[0][0] != base and
          (len(matches[0][0]) != SIZE or not compare(matches[0][0], actual,
                                                       base_fields(target))["relocation_qualified"]),
          "source mutation control must lose the window")
    return dict(edit=list(edit), mutated_size=len(matches[0][0]), target_size=len(actual))


def base_fields(target):
    return BASE_FIELDS


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-node115-ipv4-attempt-26d4570/verify.py', '0x26d4570 base Ipv4Addr attempt: let (_, s) = <(String, String) producer>(); Ok(s.parse::<Ipv4Addr>()?) as anyhow::Result<Ipv4Addr> 233 bytes, 206 raw, 7 edges', 'PASS #115 base Ipv4Addr attempt 0x26d4570, 1 FDEs, 233 bytes, 233 corruption controls, two fresh builds, source control differs']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    records, code = rebuild(target)
    check((records, code) == rebuild(target), "two fresh builds")
    global BASE_FIELDS
    BASE_FIELDS = records[0]["relocations"]
    ctrl = control(target, code)
    result = dict(
        target_sha256=SHA,
        builds=BUILDS,
        source_sha256={p.relative_to(HERE / "source").as_posix(): sha(p.read_bytes()) for p in sorted((HERE / "source").rglob("*")) if p.is_file()},
        **known,
        control=ctrl,
        records=records,
    )
    for name, text in (("records.json", json.dumps(result, indent=1)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text + "\n")
        check((HERE / name).read_text() == text + "\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    total = sum(r["end"] - r["start"] for r in records)
    print(f"PASS #115 base Ipv4Addr attempt 0x26d4570, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two fresh builds, source control differs")


if __name__ == "__main__":
    main()
