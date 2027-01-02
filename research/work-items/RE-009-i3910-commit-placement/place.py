"""RE-009 #3910. Rebuild and place the #115 checkpoint commit, without executing either binary."""
import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import json
from tempfile import TemporaryDirectory

import capstone
import elftools
from witness import (Blind, END, HERE, OLD, SHA, SOURCE, START, checkpoint, cleanups,
                     compare, events, imports, only, records, require, sha, tables, unwind)

FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Csymbol-mangling-version=v0", "-Awarnings"]
GOT = {"sdallocx", "drop_slow", "memcpy", "memmove", "commit_account", "once", "panic_in_cleanup"}
DATA = {"mode", "state", "vtable", "location", "empty_hi", "empty_lo"}
NAMES = {
    "sdallocx": "_rjem_sdallocx$", "memmove": "^memmove$", "memcpy": "^memcpy$",
    "commit_account": "5state11put_account$", "remove_account": "2Db14remove_account$",
    "remove_batch": "5Slots12remove_batch$", "remove_slot": "5Slots11remove_slot$",
    "update": "5Slots6update$", "drop_slow": "5state4CodeE9drop_slow",
    "once": "5futex.*4Once4call$", "panic_in_cleanup": "16panic_in_cleanup$",
    "resume": "^_Unwind_Resume$", "drop_tuple": "drop_in_placeT.*7Address.*7AccountE",
    "drop_box": "drop_in_place.*6Option.*3Box.*11AccountInfo",
    "drop_inner": "RawIntoIterTAyj4_.*4Slot.*4Drop4drop",
    "drop_outer": "RawIntoIterTNt.*7Address.*7Account.*4Drop4drop",
    "drop_table": "RawTableTAyj4_.*4Slot.*4Drop4drop",
}


def build():
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        home = path / "empty"
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home))
        src = SOURCE / "harness"
        ext = ["-L", tmp]
        for n in ("jem_shim", "state", "commit"):
            subprocess.run(FLAGS + ["--crate-type=rlib", "--crate-name=" + n, "-Ccodegen-units=16",
                                   *ext, src / (n + ".rs")], env=env, cwd=tmp, check=True)
            ext += ["--extern", f"{n}={path}/lib{n}.rlib"]
        subprocess.run(FLAGS + ["--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
                                "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, src / "main.rs"],
                       env=env, cwd=tmp, check=True)
        require(not any(home.iterdir()), "CARGO_HOME")
        return {p.name: p.read_bytes() for p in sorted(path.glob("*.o"))
                if p.name.startswith(("app.commit.", "app.std-", "app.core-"))}


def fields(obj, sec):
    return [dict(offset=offset, width=4, kind=kind, addend=add, symbol=obj.symbol(index))
            for offset, (kind, index, add) in sorted(obj.relocations(sec).items())]


def classify(obj, idx, add):
    name = obj.symbol(idx)
    _, _, sec, at, _ = obj.syms[idx]
    if name.startswith(".LCPI"):
        require(obj.section_name(sec) == ".rodata.cst16" and obj.sh[sec][9] == 16, "mergeable literal")
        value = obj.section(sec)[at:at + 16]
        return {events.EMPTY[:16]: "empty_lo", events.EMPTY[16:]: "empty_hi"}[value]
    if "10BUILD_MODE" in name:
        return {-4: "mode", 20: "state"}[add]
    if sec and obj.section_name(sec).startswith(".data.rel.ro."):
        return {40: "vtable", 24: "location"}[len(obj.section(sec))]
    return only(role for role, pattern in NAMES.items() if re.search(pattern, name))


def definitions(objs):
    return {name: (obj, sec) for obj in objs
            for names, sec, start, size in obj.functions() for name in names
            if start == 0 and size == len(obj.section(sec))}


def symbols(t, blobs):
    objs = [unwind.Object(b) for b in blobs.values()]
    defs = definitions(objs)
    symbol = only(n for n in defs if re.search(r"2Db6commit(\.llvm\.\d+)?$", n))
    obj, sec = defs[symbol]
    source = obj.section(sec)
    rows = fields(obj, sec)
    data, imports_by_role = {}, {}
    require(len(rows) == 35 and len(source) == END - START, "object extent")
    for r in rows:
        o = r["offset"]
        kind, idx, add = obj.relocations(sec)[o]
        role = r["role"] = classify(obj, idx, add)
        require(kind == (2 if role in DATA else 9 if role in GOT else 4), "reference form")
        require(add == (20 if role == "state" else -4) and source[o:o + 4] == bytes(4), "blank field")
        if role in ("vtable", "location"):
            data[role] = obj.syms[idx][2]
        if role == "drop_box":
            require(obj.syms[idx][1] == 3 and defs[r["symbol"]][0] is obj, "private section symbol")
        if role.startswith("drop_") or role in ("once", "panic_in_cleanup", "mode"):
            imports_by_role[role] = r["symbol"]
    require({r["role"] for r in rows} == set(NAMES) | DATA, "symbol classification")
    pools = {}
    for role, name in imports_by_role.items():
        if role in ("drop_slow", "mode"):
            continue
        owner, index = defs[name]
        pools[role] = t.matches(role, owner.section(index), fields(owner, index))
    require(defs[imports_by_role["drop_outer"]][0] is defs[imports_by_role["drop_inner"]][0],
            "iterator siblings")
    vtable = data["vtable"]
    location = data["location"]
    slots = {}
    for pos, (kind, idx, add) in obj.relocations(vtable).items():
        name = obj.symbol(idx)
        require(kind == 1 and add == 0 and "call_once_force" in name
                and ("6vtable" in name) == (pos == 24), "closure methods")
        fn = obj.syms[idx][2]
        slots[pos] = t.matches("once_method_" + str(pos), obj.section(fn), fields(obj, fn))
    require(set(slots) == {24, 32}, "vtable offsets")
    owner, mode = only((unit, sh) for unit in objs for n, kind, sh, pos, size in unit.syms
                       if kind == 1 and sh and pos == 0 and size == 32 and unit.text(n) == imports_by_role["mode"])
    require(set(owner.relocations(mode)) == {0}, "mode pointer field")
    kind, idx, add = owner.relocations(mode)[0]
    require(kind == 1 and not add and "build_mode4init" in owner.symbol(idx), "cache hook")
    constants = {name: obj.section(i) for name, i in data.items()}
    constants["mode"] = owner.section(mode)
    kind, idx, add = obj.relocations(location)[0]
    _, _, ro, at, _ = obj.syms[idx]
    length, line, col = struct.unpack_from("<QII", constants["location"], 8)
    require(len(obj.relocations(location)) == 1 and kind == 1 and (line, col) == (219, 20), "once.rs")
    constants["file"] = obj.section(ro)[at + add:at + add + length]
    return symbol, source, rows, pools, constants, slots, obj.frame(sec, 0), defs


def bind(t, pools, constants, slots):
    roles = checkpoint(t) | imports(t) | cleanups(t, pools)
    for role in ("once", "panic_in_cleanup"):
        roles[role] = t.got(only(pools[role]))
    roles.update(tables(t, roles["once"]))
    for role, value in constants.items():
        pos = roles[role] if role != "file" else t.relative[roles["location"]]
        require(t.read(pos, len(value)) == value, "static " + role)
    for pos, choices in slots.items():
        require(t.relative[roles["vtable"] + pos] in choices, "Once closure")
    require(not set(roles.values()).intersection(range(START, END)), "internal prediction")
    return roles


def apply(source, rows, roles, skip=()):
    body = bytearray(source)
    for row in rows:
        off, add, name = row["offset"], row["addend"], row["role"]
        if name not in skip:
            symbol = roles["mode" if name == "state" else name]
            struct.pack_into("<i", body, off, symbol + add - (START + off))
    return bytes(body)


def controls(t, source, rows, roles, pools):
    """A masked comparison accepts a changed field. A placement must detect the change."""
    expected = t.body(START)
    for row in rows:
        offset = row["offset"]
        bad = bytearray(expected)
        bad[offset] ^= 1
        require(compare(source, bad, rows)["relocation_qualified"] and
                not compare(apply(source, rows, roles), bad, [])["raw_equal"], "field corruption")
    # Same bytes in the called bodies after their own relocations, wrong identity in this caller.
    twins = 0
    for role in ("drop_table", "drop_box", "drop_inner"):
        for dst in pools[role]:
            if dst != roles[role]:
                bad = apply(source, rows, roles | {role: dst})
                require(bad != expected and compare(bad, expected, rows)["relocation_qualified"],
                        "indistinguishable cleanup")
                twins += 1
    for a, b in [("remove_slot", "remove_account"), ("remove_batch", "update"),
                 ("empty_hi", "empty_lo"), ("memcpy", "memmove"), ("vtable", "location")]:
        bad = apply(source, rows, roles | {a: roles[b], b: roles[a]})
        require(bad != expected and compare(bad, expected, rows)["relocation_qualified"], "swapped operands")
    print("rejected", len(rows), "bit flips,", twins, "alternate cleanup copies, 5 role swaps")


def prior(t, rows):
    # Only after prediction, compare the old revm probe. Its two merged sites still differ.
    report = records(OLD)
    before = report["compiler"]
    body = (OLD / "body.bin").read_bytes()
    require(report["node115_sha256"] == SHA and sha(body) == before["body_sha256"], "old probe input")
    equal = sum(a == b for a, b in zip(body, t.body(START)))
    current = [r["role"] for r in rows if r["site"] not in {0x38c38c2, 0x38c39fd}]
    require(current == [r["role"] for r in before["relocations"]] and
            (len(current), len(body), equal) == (33, 2141, 342), "different old experiment")
    print("earlier revm probe", len(body), "bytes,", equal, "common raw positions,", len(current),
          "roles in order after the two merged sites")


def verify(blobs):
    t = Blind()
    symbol, source, rows, pools, constants, slots, frame, _ = symbols(t, blobs)
    roles = bind(t, pools, constants, slots)
    placed = apply(source, rows, roles)
    cautious = apply(source, rows, roles, {"drop_box"})
    remain = [r.copy() for r in rows if r["role"] == "drop_box"]
    print("predicted while sealed", sha(placed), "leaving local box open", sha(cautious))
    t.unseal()
    target = t.body(START)
    require(source == (SOURCE / "bodies.bin").read_bytes() and
            symbol == only(records(SOURCE)["records"])["compiled_symbol"], "matched compiler baseline")
    require(placed == target, "placement mismatch")
    decoded = t.external(START)
    require(len(decoded) == len(rows), "operand count")
    for r in rows:
        off = r["offset"]
        i, actual = decoded[off]
        name = r["role"]
        require(roles[name] == actual and (i.mnemonic == "call") == (name not in DATA), "operand readback")
        r.update(site=i.address, address=actual, encoding=placed[off:off + 4].hex())
        if name in GOT and name not in ("memmove", "memcpy"):
            r["resolved"] = t.relative[actual]
        print(f"{i.address:#x} +{off:#05x} {name:17} {r['encoding']} {actual:#x}",
              "-> " + hex(r["resolved"]) if "resolved" in r else "-")
    comparisons = {}
    for name, body, masks in [("raw", source, rows), ("bounded", cautious, remain), ("placed", placed, [])]:
        result = compare(body, target, masks)
        require(result["relocation_qualified"], name)
        comparisons[name] = dict(result, source_body_sha256=sha(body))
        print(name, result["raw_equal_bytes"], "/", len(body), "equal, masked bytes", result["relocation_bytes"])
    controls(t, source, rows, roles, pools)
    prior(t, rows)
    image = unwind.Image(t.data, unwind.TARGET_NAMES)
    original = image.frame(START)
    require(not unwind.differences(frame, original) and frame["sites"] == original["sites"]
            and frame["filters"] == original["filters"], "frame mismatch")
    print("frame equal", unwind.FIELDS, len(frame["sites"]), "LSDA sites")
    indirect = {k: t.relative[roles[k]] for k in GOT - {"memcpy", "memmove"}}
    indirect.update(memcpy=0x7000010, memmove=0x7000020)
    native = events.Section(START, target, roles, indirect)
    rebuilt = events.Section(START, placed, roles, indirect)
    seen, visited = events.check(native, rebuilt, original, frame)
    unused = [i for i in t.disassemble(START, target) if i.address not in seen]
    require(seen == visited and len(seen) == 425 and len(unused) == 3 and
            all(i.mnemonic == "nop" for i in unused), "trace instruction coverage")
    events.mutations(rebuilt)
    doc = dict(target_sha256=SHA, start=START, end=END, target_body_sha256=sha(target),
               rustc=FLAGS, compiled_symbol=symbol, objects={k: sha(v) for k, v in blobs.items()},
               evidence=t.proof, operands=rows, comparisons=comparisons, bounded_relocations=remain,
               fde=t.fdes[START], frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()},
               alignment_nops=[i.address for i in unused])
    return {"placed.bin": placed, "bounded.bin": cautious,
            "records.json": (json.dumps(doc, indent=1) + "\n").encode()}


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument("--record", action="store_true")
    opts = ap.parse_args()
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "pyelftools", elftools.__version__)
    version = subprocess.check_output(FLAGS[:2] + ["-vV"], text=True)
    require("host: x86_64-unknown-linux-gnu" in version and "rustc 1.95.0 (59807616e" in version, "toolchain")
    print(version.strip())
    print(*FLAGS, "-Ccodegen-units=16 (rlibs) -Clto=thin -Csave-temps (link)")
    blobs = build()
    require(blobs == build(), "two clean builds differ")
    print("two builds, identical commit, std and core object sets", len(blobs))
    for name, data in verify(blobs).items():
        print(name, len(data), sha(data))
        path = HERE / name
        if opts.record:
            path.write_bytes(data)
        else:
            require(data == path.read_bytes(), name + " changed")


if __name__ == "__main__":
    main()
