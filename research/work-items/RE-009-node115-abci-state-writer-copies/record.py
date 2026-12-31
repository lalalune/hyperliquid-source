"""Static RE-009 comparison for the #115 generic state writer (ten 740-byte copies) and its two map_err closures.

The probe crate fu holds write_value<T: Serialize>(value, path) with track_caller: /dev/null skip, .rmp
(ASCII case-insensitive) to rmp_serde::to_vec_named, otherwise serde_json::to_vec_pretty, both errors mapped to
anyhow!("savep {path}: {e}"), then ensure_parent(path) and write_bytes(bytes, path). The app crate instantiates it.
Profile cgu16 reproduces write_value; profile cgu1 reproduces the closures (format_err keeps its template argument
only when a second anyhow! call shares the module). Nothing executes the node binary.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import elf_index
from dispatch import ROOT, LocalData, Target, compare, mutations, operands, require, sha

PROBE = HERE / "probe"
COPIES = (0x26A4E10, 0x26A55A0, 0x422ED40, 0x422F030, 0x50DD6E0, 0x50DD9D0, 0x50DE010, 0x50DEB30, 0x50DEE20, 0x50DF110)
CLAIMED = (0x26A55A0, 0x422ED40, 0x50DD9D0, 0x50DE010, 0x50DEB30)
ALREADY_REGISTERED = {0x50DF4C0: "node115-upper-twin-50df4c0"}
WRITER_TOKEN = "2fu11write_value17h"
CLOSURE_TOKEN = "2fu11write_value28_$u7b$$u7b$closure$u7d$$u7d$17h"
SHARED = {
    "Components": 0x5CAB560, "eq_ignore_ascii_case": 0x159FCA0, "_rjem_malloc": 0x6355830,
    "ensure_parent": 0x15020F0, "write_bytes": 0x15024A0, "_rjem_sdallocx": 0x635DE30,
    "handle_error": 0x141E264, "_Unwind_Resume": 0x63F0A50,
}
RODATA = {235: b"rmp", 416: b"  "}
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def build(out, units, probe=PROBE):
    target = out / ("cgu%d" % units)
    env = {**os.environ, "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": str(units), "RUSTFLAGS": "-Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--manifest-path", str(probe / "Cargo.toml")],
                   cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


def functions(paths, token):
    found = {}
    for path in paths:
        obj = LocalData(path.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or token not in name_at(off):
                continue
            name = name_at(off)
            require(value == 0 and size == obj.secs[idx]["size"], name)
            fields = []
            for i, section in enumerate(obj.secs):
                if section["type"] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack("<QQq", obj.read(i)):
                    o, _, _, index, _, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]["name"]
                    fields.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref))
            item = (name, obj.read(idx), sorted(fields, key=lambda f: f[0]["offset"]))
            if name in found:
                require(found[name][1] == item[1], "ambiguous copies " + name)
            found[name] = item
    return list(found.values())


def resolve(target, start, native, fields):
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _ in fields}, "relocation offsets %x" % start)
    rows = []
    for r, ref in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   effective_va=hex(va))
        if r["kind"] == 9:
            va = target.relative[va]
        row["destination"] = hex(va)
        rows.append(row)
    return rows


def bind_writer(target, start, native, fields):
    rows = resolve(target, start, native, fields)
    serialize = []
    for row in rows:
        dest = int(row["destination"], 16)
        ref = row["source_symbol"]
        key = [k for k in SHARED if k in ref]
        if key:
            require(dest == SHARED[key[0]], row)
        elif "Serialize$GT$9serialize" in ref:
            require(row["kind"] == 4, row)
            row["open_callee_body_bytes"] = len(target.body(dest))
            serialize.append(dest)
        elif "closure" in ref:
            require(row["kind"] == 4, row)
        elif ref.startswith(".rodata"):
            want = RODATA[row["offset"]]
            require(target.read(dest, len(want)) == want, row)
            row["rodata"] = want.decode()
        else:
            require(False, row)
    require(len(serialize) == 2, "two serializer calls")
    return rows, serialize


def call_sites(target, start):
    text = [s for s in target.sections if s["name"] == ".text"][0]
    base = text["address"]
    data = target.read(base, text["size"])
    out = []
    for m in re.finditer(b"\xe8", data):
        i = m.start()
        if i + 5 <= len(data) and base + i + 5 + struct.unpack_from("<i", data, i + 1)[0] == start:
            out.append(base + i)
    return out


def location_before(target, site):
    """Location passed in rcx (track_caller), if the call site loads it with lea rcx, [rip+disp]."""
    for back in range(0x10, 0x80):
        insns = list(MD.disasm(target.read(site - back, back), site - back))
        if sum(i.size for i in insns) != back:
            continue
        loc = None
        for i in insns:
            if i.mnemonic == "lea" and i.op_str.startswith("rcx, [rip"):
                disp = int(i.op_str.split(" ")[-1].strip("]"), 16)
                loc = i.address + i.size + (-disp if "- " in i.op_str else disp)
        if loc is None:
            continue
        n, word = struct.unpack("<QQ", target.read(loc + 8, 16))
        return dict(location=hex(loc), file=target.read(target.relative[loc], n).decode(),
                    line=word & 0xFFFFFFFF, column=word >> 32)
    return None


def any_location(target, site):
    """Last rip-relative lea before a call site whose target reads as a core::panic::Location, with the register."""
    for back in range(0x20, 0x60):
        insns = list(MD.disasm(target.read(site - back, back), site - back))
        if sum(i.size for i in insns) == back:
            break
    found = None
    for i in insns:
        if i.mnemonic == "lea" and "[rip" in i.op_str:
            disp = int(i.op_str.split(" ")[-1].strip("]"), 16)
            loc = i.address + i.size + (-disp if "- " in i.op_str else disp)
            if loc in target.relative:
                n, word = struct.unpack("<QQ", target.read(loc + 8, 16))
                try:
                    name = target.read(target.relative[loc], n).decode()
                except (UnicodeDecodeError, ValueError):
                    continue
                if name.endswith(".rs"):
                    found = dict(register=i.op_str.split(",")[0], location=hex(loc), file=name,
                                 line=word & 0xFFFFFFFF, column=word >> 32)
    return found


def wrapper_sites(target, site):
    """For a call site without a local Location: callers of the enclosing FDE and the Location they load."""
    _, ents = elf_index.unwind_index(target.data)
    start = max(e["start"] for e in ents if e["start"] <= site)
    return dict(wrapper=hex(start), callers=[dict(site=hex(c), caller_location=any_location(target, c))
                                             for c in call_sites(target, start)])

def census(target, size, body, relocs):
    _, ents = elf_index.unwind_index(target.data)
    hits = []
    for e in ents:
        native = target.body(e["start"])
        if len(native) == size and compare(body, native, relocs)["relocation_qualified"]:
            hits.append(hex(e["start"]))
    return hits


DEVNULL = "    if path == \"/dev/null\" {\n        return Ok(());\n    }\n"
CONTROLS = {
    "case-sensitive extension e == rmp": ("e.eq_ignore_ascii_case(\"rmp\")", "e == \"rmp\""),
    "rmp_serde::to_vec (compact, not named)": ("rmp_serde::to_vec_named(value)", "rmp_serde::to_vec(value)"),
    "ensure_parent before serialization": (DEVNULL, DEVNULL + "    ensure_parent(path)?;\n"),
}


def controls(out, native):
    rows = []
    for n, (label, (old, new)) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.rmtree(probe, ignore_errors=True)
        shutil.copytree(PROBE, probe)
        lib = probe / "fu/src/lib.rs"
        text = lib.read_text()
        require(old in text, label)
        lib.write_text(text.replace(old, new))
        bodies = functions(build(probe, 16, probe), WRITER_TOKEN)
        sizes = sorted(len(b) for _, b, _ in bodies)
        qual = any(len(b) == len(native) and compare(b, native, [r for r, _ in f])["relocation_qualified"]
                   for _, b, f in bodies)
        print("control", label, sizes, "relocation_qualified", qual)
        require(not qual, label)
        rows.append(dict(control=label, body_bytes=sizes, relocation_qualified=qual))
    return rows


def record(target, role, start, name, body, fields, offset):
    native = target.body(start)
    relocs = [r for r, _ in fields]
    require(len(native) == len(body), "size %x" % start)
    comparison = compare(body, native, relocs)
    require(comparison["relocation_qualified"], "not qualified %x" % start)
    mutations(target, start, body, native, relocs)
    print(hex(start), role, len(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    return dict(role=role, symbol=name, start=start, end=start + len(native), target_body_sha256=sha(native),
                source_offset=offset, source_length=len(body), source_body_sha256=sha(body),
                relocations=relocs, comparison=comparison)


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    paths16 = build(out, 16)
    (wname, wbody, wfields), = functions(paths16, WRITER_TOKEN)
    local = functions(paths16, CLOSURE_TOKEN)
    closures = functions(build(out, 1), CLOSURE_TOKEN)
    rmp = [c for c in closures if any("rmp_serde" in ref for _, ref in c[2])]
    jsn = [c for c in closures if any("serde_json" in ref for _, ref in c[2])]
    require(len(rmp) == 1 and len(jsn) == 1, "closure selection")
    blob = wbody + rmp[0][1] + jsn[0][1]
    kinds = {}
    for name, _, fields in local:
        tags = {"rmp_error_closure" for _, ref in fields if "rmp_serde" in ref} | {"json_error_closure" for _, ref in fields if "serde_json" in ref}
        require(len(tags) == 1, name)
        kinds[name] = tuple(tags)
    require(sorted(k[0] for k in kinds.values()) == ["json_error_closure", "rmp_error_closure"], "cgu16 closures")
    records = []
    pairs = set()
    closure_dests = {}
    for start in COPIES:
        rec = record(target, "state_writer", start, wname, wbody, wfields, 0)
        rec["links"], serializers = bind_writer(target, start, target.body(start), wfields)
        for row in rec["links"]:
            if "closure" in row["source_symbol"]:
                sym = row["source_symbol"].replace(".text.unlikely.", "")
                closure_dests.setdefault(int(row["destination"], 16), set()).add((kinds[sym][0], start))
        pairs.add(tuple(serializers))
        rec["claimed_for_abci"] = start in CLAIMED
        rec["call_sites"] = [dict(site=hex(s), caller_location=location_before(target, s))
                             for s in call_sites(target, start)]
        for site in rec["call_sites"]:
            if site["caller_location"] is None:
                site["wrapper"] = wrapper_sites(target, int(site["site"], 16))
        print("  serializers", [hex(x) for x in serializers], "call sites", rec["call_sites"])
        records.append(rec)
    require(len(pairs) == len(COPIES), "serializer pairs are per copy")
    offsets = {"rmp_error_closure": len(wbody), "json_error_closure": len(wbody) + len(rmp[0][1])}
    unmatched = []
    for dest in sorted(closure_dests):
        roles = {r for r, _ in closure_dests[dest]}
        require(len(roles) == 1, hex(dest))
        role, = roles
        name, body, fields = rmp[0] if role == "rmp_error_closure" else jsn[0]
        native = target.body(dest)
        if len(native) != len(body) or not compare(body, native, [r for r, _ in fields])["relocation_qualified"]:
            row = dict(role=role, start=hex(dest), native_bytes=len(native), source_bytes=len(body),
                       writer_copies=sorted(hex(c) for _, c in closure_dests[dest]))
            print("  UNMATCHED closure", row)
            unmatched.append(row)
            continue
        rec = record(target, role, dest, name, body, fields, offsets[role])
        rec["links"] = resolve(target, dest, target.body(dest), fields)
        callers = sorted({c for _, c in closure_dests[dest]})
        rec["writer_copies"] = [hex(c) for c in callers]
        rec["claimed_for_abci"] = any(c in CLAIMED for c in callers) and dest not in ALREADY_REGISTERED
        if dest in ALREADY_REGISTERED:
            rec["already_registered"] = ALREADY_REGISTERED[dest]
        rec["call_sites"] = [dict(site=hex(s)) for s in call_sites(target, dest)]
        print("  writer copies", rec["writer_copies"], "claimed", rec["claimed_for_abci"])
        records.append(rec)
    cens = {}
    for label, (name, body, fields) in (("state_writer", (wname, wbody, wfields)), ("rmp_error_closure", rmp[0]),
                                        ("json_error_closure", jsn[0])):
        cens[label] = census(target, len(body), body, [r for r, _ in fields])
        print("census", label, len(body), cens[label])
    require(cens["state_writer"] == [hex(c) for c in COPIES], "writer census")
    negatives = controls(out, target.body(0x50DD9D0))
    result = dict(target_sha256=sha(target.data), records=records, unmatched_closures=unmatched, census=cens, controls=negatives)
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
