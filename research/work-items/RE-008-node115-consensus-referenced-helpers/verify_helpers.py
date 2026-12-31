#!/usr/bin/env python3
"""RE-008. Rebuild serde field helpers and verify target-bound references."""
import argparse
import collections
import csv
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

THIS = Path(__file__).resolve().parent
PRIOR = THIS.parent / "RE-008-node115-consensus-signing-bindings"
sys.path.insert(0, str(PRIOR))
from verify import (ROOT, SHA, Object, Target, MD, X86_OP_IMM, X86_OP_MEM,
                    check, compare, sha)

SERDE = ROOT / "src/node-runtime/vendor/serde_json-1.0.154"
PATH = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
LITERAL = b"internal error: entered unreachable code"
# Key writer -> unreachable literal, Location, capacity extension helper.
GROUPS = {0x26077c0: (0x5f2167, 0x6433bb0, 0x231e050),
          0x4713ba0: (0x7db8e6, 0x6493ad0, 0x43bd910),
          0x510d230: (0x91c251, 0x64a1eb8, 0x5963a10)}
FLAGS = {"base": [], "optimized": ["-Cpasses=default<O3>"]}
PINS = {"helpers.tsv": "9a863b327651b903653312a203031f3ae307fae20c95b942c6221bd70bba5ab6",
        "targets.tsv": "04cad451a589152f258e0511b34f4cd71f587867b7e2cad56db5c66daf73fe6a",
        "operands.tsv": "50a49fa20c175b00df7ce307f236173993645eb329484d641968fe0f5746c70b"}


def table(name):
    path = PRIOR / name
    check(sha(path.read_bytes()) == PINS[name], "prior inventory")
    return list(csv.DictReader(path.read_text().splitlines(), delimiter="\t"))


def build(dest):
    env = dict(os.environ, CARGO_HOME=str(dest / "empty"), CARGO_TARGET_DIR=str(dest / "target"),
               CARGO_BUILD_JOBS="3",
               RUSTFLAGS=f"-Crelocation-model=pie --remap-path-prefix={SERDE}={PATH}")
    objects = {}
    for mode, flags in FLAGS.items():
        args = ["cargo", "+1.95.0", "rustc", "--manifest-path", str(THIS / "Cargo.toml"),
                "--offline", "--locked", "--lib", "--release", "--", "--emit=obj", *flags]
        deps = dest / "target/release/deps"
        prior = set(deps.glob("reference_json-*.o"))
        subprocess.run(args, cwd=ROOT, env=env, check=True)
        file, = set(deps.glob("reference_json-*.o"))-prior
        objects[mode] = Object(file.read_bytes())
    return objects


def core():
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True)
    lib, = Path(sysroot.strip()).glob("libcore-*.rlib")
    for name in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if name.endswith(".o"):
            data = subprocess.check_output(["ar", "p", lib, name])
            if b"panic_const_sub_overflow" in data:
                return Object(data)
    raise ValueError("missing overflow implementation")


def templates(objects):
    index = collections.defaultdict(list)
    for mode, obj in objects.items():
        for symbol, kind, section, val, length in obj.syms:
            if kind != 2 or val or length != len(obj.body(section)):
                continue
            if mode == "sysroot":
                if "panic_const_sub_overflow" not in symbol:
                    continue
                tag = "sub_overflow"
            else:
                name = re.search(r"(entry[0-9]+|empty_field)17h[0-9a-f]+E$", symbol)
                if not name:
                    continue
                tag = name.group(1)
                if (tag in {"entry0", "entry12", "entry72"}) != (mode == "optimized"):
                    continue
            check(obj.names[section].startswith(".text."), symbol)
            links = list(obj.relocs(section))
            rel = [dict(offset=off, type=typ, width=4, addend=add) for off, typ, add, *_ in links]
            index[length].append((tag, mode, obj, section, symbol, links, rel))
    return index


def check_location(target, site, obj, idx):
    literal = (PATH+"/src/ser.rs").encode()
    data = obj.body(idx)
    (off, typ, add, _, section, value), = obj.relocs(idx)
    check((off, typ) == (0, 1), "source Location RELA")
    check(obj.body(section)[add+value:add+value+len(literal)] == literal, "remapped source path")
    check(target.relative[site] == 0x449ad3 and
          target.read(".rodata", target.relative[site], len(literal)) == literal, "Location pointer")
    check(data == target.read(".data.rel.ro", site, 24) ==
          struct.pack("<QQII", 0, len(literal), 664, 42), "Location data")
    return dict(source_pointer_addend=add+value, path=literal.decode(), location_hex=data.hex(),
                target_relative=[site, 8, target.relative[site]])


def bind(target, start, blob, sample, addresses):
    tag, mode, obj, sid, symbol, links, rel = sample
    raw = obj.body(sid)
    observed = [start+off+struct.unpack_from("<i", blob, off)[0]-add for off, _, add, *_ in links]
    if mode == "sysroot":
        roles = ["sub_literal", "panic_fmt"]
        expected = [0x46eb80, 0x64df6b8]
    else:
        key = observed[0]
        message, loc, grow = GROUPS[key]
        roles = ["serialize_key", "panic_literal", "location", "panic", "reserve"]
        expected = [key, message, loc, 0x64df730, grow]
        if tag == "empty_field":
            roles.append("reserve")
            expected.append(grow)
        else:
            roles.insert(1, "collect")
            expected.insert(1, observed[1])
    check(observed == expected, (hex(start), "bindings"))
    sites, rebuilt = [], bytearray(raw)
    for role, dest, (off, typ, add, sym, idx, val) in zip(roles, expected, links, strict=True):
        check(add == -4 and val == 0 and raw[off:off+4] == bytes(4), "RELA field")
        detail = {}
        if role in ("panic_literal", "sub_literal"):
            msg = LITERAL if role == "panic_literal" else b"attempt to subtract with overflow"
            check(typ == 2 and obj.body(idx) == msg == target.read(".rodata", dest, len(msg)),
                  "panic text")
            detail["text"] = msg.decode()
        elif role == "location":
            check(typ == 2, "Location RELA kind")
            detail = check_location(target, dest, obj, idx)
        elif role in ("panic", "panic_fmt"):
            actual = 0x1680e60 if role == "panic" else 0x1680e80
            check(typ == 9 and target.relative[dest] == actual and sym.endswith(role), "GOT binding")
            detail["relative"] = actual
            detail["callee_sha256"] = sha(target.body(actual))
        else:
            token = {"reserve": "do_reserve_and_handle", "serialize_key": "serialize_key",
                     "collect": "7collect17h"}[role]
            check(typ == 4 and token in sym and idx and dest in target.ends, "direct binding")
            body = target.body(dest)
            detail["callee_sha256"] = sha(body)
            if role == "collect":
                # Validate the observed sequence boundary, leaving its
                # individual payload serializer outside this comparison.
                markers = [(i.address-dest, i.operands[1].imm) for i in MD.disasm(body, dest)
                           if i.mnemonic == "mov" and len(i.operands) == 2
                           and i.operands[0].type == X86_OP_MEM and i.operands[0].size == 1
                           and i.operands[1].type == X86_OP_IMM
                           and i.operands[1].imm in (91, 93, 123, 125)]
                check([v for _, v in markers[:2]] == [91, 93], "array delimiters")
                detail["observed_delimiters"] = markers[:2]
            else:
                check(dest in addresses and token in addresses[dest]["callee_symbol"] and
                      addresses[dest]["target_body_sha256"] == sha(body), "registered callee")
        sites.append(dict(role=role, destination=dest, object_symbol=sym, **detail))
        struct.pack_into("<i", rebuilt, off, dest+add-(start+off))
    check(bytes(rebuilt) == blob, "fixed positions")
    for r in rel:
        copy = bytearray(rebuilt)
        copy[r["offset"]] ^= 1
        check(copy != blob and compare(copy, blob, rel)["relocation_qualified"], "masked mutation")
    bad = bytes([raw[0]^1])+raw[1:]
    check(not compare(bad, blob, rel)["relocation_qualified"], "unmasked mutation")
    return sites


def verify(objects, target, addresses):
    source = bytearray()
    offsets = {}
    records = []
    index = templates(objects)
    targets = {r["address"]: r["fde"] for r in table("targets.tsv")}
    refs = collections.defaultdict(list)
    for r in table("operands.tsv"):
        refs[targets[r["destination"]]].append(r["pc"])
    for r in table("helpers.tsv"):
        if r["comparison"] != "unmapped":
            continue
        va = int(r["start"], 16)
        dst = target.body(va)
        check(len(dst) == int(r["length"]) and sha(dst) == r["target_sha256"], "helper extent")
        matches = []
        for t in index[len(dst)]:
            code = t[2].body(t[3])
            diff = compare(code, dst, t[-1])
            if diff["relocation_qualified"]:
                matches.append((t, code, diff))
        if not matches:
            continue
        (sample, code, diff), = matches
        tag, mode, _, _, symbol, _, rel = sample
        sites = bind(target, va, dst, sample, addresses)
        digest = sha(code)
        if digest not in offsets:
            offsets[digest] = len(source)
            source.extend(code)
        records.append(dict(start=va, end=va+len(dst), target_body_sha256=sha(dst), name=tag,
                            mode=mode, source_symbol=symbol, source_offset=offsets[digest],
                            source_body_sha256=digest, relocations=rel, comparison=diff,
                            reference_pcs=refs[hex(va)], sites=sites))
    return dict(target_sha256=SHA, records=records), bytes(source)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    target = Target()
    registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    addresses = {r["start"]:r for r in registry["windows"]}
    decoded = {}
    for dest in list(GROUPS)+[v[2] for v in GROUPS.values()]:
        callee = addresses[dest]
        ref = callee["relocations"]
        path = ref["path"]
        if path not in decoded:
            raw = (ROOT / path).read_bytes()
            check(sha(raw) == registry["evidence_sha256"][path], "callee census")
            decoded[path] = json.loads(raw)
        key, pos, _ = ref["pointer"]
        rec = decoded[path][key][pos]
        check(rec["start"] == dest and rec["end"] == target.ends[dest] and
              rec["target_body_sha256"] == callee["target_body_sha256"], "callee evidence")
        callee["callee_symbol"] = rec["symbol" if key == "records" else "source_symbol"]
    core_obj = core()
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as dest:
            result = verify(dict(build(Path(dest)), sysroot=core_obj), target, addresses)
        if i == 0:
            prior = result
        else:
            check(result == prior, "independent writer rebuilds differ")
    doc, source = result
    rows = doc["records"]
    print(SHA, len(rows), "matches", sum(r["end"]-r["start"] for r in rows), "bytes")
    print("modes", dict(collections.Counter(r["mode"] for r in rows)), "templates",
          len({r["source_body_sha256"] for r in rows}))
    print("sites", sum(len(r["sites"]) for r in rows),
          "caller references", sum(len(r["reference_pcs"]) for r in rows))
    check(len(rows) == 96 and sum(r["end"]-r["start"] for r in rows) == 32713, "comparison set")
    for file, content in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", source)]:
        if args.write:
            (THIS / file).write_bytes(content)
        check((THIS / file).read_bytes() == content, file)
        print(file, sha(content))
    print("PASS two clean writer builds, sysroot object, fixed positions, data, negative controls")


if __name__ == "__main__":
    main()
