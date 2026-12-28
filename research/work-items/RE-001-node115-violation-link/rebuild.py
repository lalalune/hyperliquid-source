"""Link lock-order diagnostics from rustc objects and independent #115 data anchors."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NAME = runpy.run_path(str(HERE.parent / "RE-001-node115-lock-name/rebuild.py"))
LIFE, PREV, require, read_va, sha, name = (NAME[k] for k in
                                          ("LIFE", "PREV", "require", "read_va", "sha", "name"))
WAVE = HERE.parent / "RE-001-node115-first-party-wave4-consolidation"
PAD = (0x1686bd0, 0x1686b70, 0x168aa10)
IDENTITY = NAME["INNER"]


def build(out):
    NAME["build"](out)
    deps = out / "release/deps"
    src = HERE.relative_to(ROOT)
    args = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
            "-Coverflow-checks=off", "-Ccodegen-units=16", "-Csave-temps", "-L", f"dependency={deps}"]
    for crate in ("node115_base", "parking_lot", "rustc_hash", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])
    subprocess.run([*args, "--crate-type=rlib", "--crate-name=identity", "--out-dir", out,
                    src / "identity.rs"], cwd=ROOT, check=True)
    for mode, flags in [("normal", []), ("expanded", ["-Cllvm-args=-import-instr-limit=2500"])]:
        folder = out / mode
        folder.mkdir(exist_ok=True)
        subprocess.run([*args, "--crate-name=violation", "--extern", f"identity={out}/libidentity.rlib",
                        "-Clto=thin", *flags, "--out-dir", folder, src / "violation.rs"],
                       cwd=ROOT, check=True)


class Objects:
    def __init__(self, folder):
        self.symbols = {}
        for path in sorted(folder.glob("violation.*.rcgu.o")):
            if not path.name.startswith(("violation.violation.", "violation.identity.", "violation.core-")):
                continue
            obj = NAME["Object"](path.read_bytes())
            for s in obj.syms:
                if s[0] and s[2] and s[1] in (1, 2):
                    self.symbols.setdefault(s[0], []).append((obj, s))

    def resolve(self, owner, ref):
        if ref[2]:
            return owner, ref
        pair, = self.symbols[ref[0]]
        return pair

    def find(self, fragment, length):
        pair, = ((o, s) for label, group in self.symbols.items() if fragment in label
                 for o, s in group if s[1] == 2 and s[4] == length)
        return pair

    def data(self, owner, ref):
        obj, s = self.resolve(owner, ref)
        raw = obj.section(s[2])
        start, end = s[3], s[3] + s[4] if s[4] else len(raw)
        fields = [r for r in obj.rels(s[2]) if start <= r[0] < end]
        return raw[start:end], [(x-start, k, a, self.resolve(obj, q)) for x, k, a, q in fields]


def one(items):
    value, = items
    return value


def placements(image, links):
    secs = {s["name"]: s for s in PREV["sections"](image)}
    ro = secs[".rodata"]
    pool = image[ro["offset"]:ro["offset"] + ro["size"]]

    def strings(text):
        return [ro["address"] + m.start() for m in re.finditer(re.escape(text), pool)]

    # Cohorts in ascending .rodata order. Select whole runs even for short labels.
    runs = [[b"LockOrderingViolation", b"reverse_edge", b"reverse_witness", b"lock_a", b"lock_b"],
            [b"LockLocation", b"id", b"call_location"],
            [b"a_lock_code_location", b"b_lock_code_location"]]
    punctuation = one(strings(b", :  {\n,\n((\n"))
    close = one(strings(b"})]attempted"))
    shared = {b"LockOrderWitness": one(strings(b"LockOrderWitness")), b"}": close,
              b" }": one(strings(b" }assertion failed: digits <")), b")": close + 1,
              b", ": punctuation, b",\n": punctuation + 7, b"(": punctuation + 9,
              b"(\n": punctuation + 10, b"    ": one(strings(b"    live"))}
    cohorts = [shared.copy() for _ in range(4)]
    for run in runs:
        for labels, addr in zip(cohorts, strings(b"".join(run)), strict=True):
            for key in run:
                labels[key] = addr
                addr += len(key)

    def locations(sec, target):
        s = secs[sec]
        return sorted(a for a, v in links.items() if v == target
                      and s["address"] <= a < s["address"] + s["size"])

    def tables(target, size):
        return [a-24 for a in locations(".data.rel.ro", target)
                if read_va(image, a-24, 24) == struct.pack("<3Q", 0, size, 8)]

    slots = {v: one(locations(".got", v)) for v in (IDENTITY, PAD[0], 0x1680500, 0x167f870, 0x167d950)}
    adapter = one(tables(PAD[0], 24))
    require(tuple(links[adapter+i] for i in (24, 32, 40)) == PAD, "PadAdapter methods")
    wave = json.loads((WAVE / "census.json").read_bytes())["records"]
    old = {rec["start"]: rec for rec in wave if rec["component"] == "foundation"}
    roles = ("&LockOrderingViolation", "LockOrderWitness", "LockLocation", "&LockLocation",
             "CodeLocation", "&CodeLocation")
    starts = {role: sorted(a for a, rec in old.items() if f"<{role} as Debug>" in rec["label"])
              for role in roles}
    require(all(len(group) == 4 for group in starts.values()), "wave 4 formatter sets")
    keys = tables(IDENTITY, 32)
    require(len(keys) == 4, "four lock id vtables")
    layouts = []
    for index, labels in enumerate(cohorts):
        methods = {role: starts[role][index] for role in roles}
        # The three known method pointers identify a contiguous four-vtable run.
        block = one(addr-32 for addr in tables(methods["LockOrderWitness"], 48)
                    if addr+32 in tables(methods["LockLocation"], 56)
                    and addr+64 in tables(methods["&LockLocation"], 8))
        methods["pair"] = links[block+24]
        methods["key"] = IDENTITY
        vtables = {k: block+i*32 for i, k in enumerate(("pair", "LockOrderWitness",
                                                       "LockLocation", "&LockLocation"))}
        vtables["CodeLocation"] = one(tables(methods["CodeLocation"], 24))
        vtables["&CodeLocation"] = one(tables(methods["&CodeLocation"], 8))
        vtables["key"] = keys[index]
        layouts.append((methods, labels, vtables))
    return layouts, old, slots, adapter


def function(pair):
    obj, ref = pair
    if ref[1] == 3:
        ref = one(s for s in obj.syms if s[1] == 2 and s[2:4] == ref[2:4] and s[4])
    require(ref[1] == 2 and ref[3] == 0, "method symbol")
    return obj, ref


def materialize(source, fields, va):
    out = bytearray(source)
    for field in fields:
        pos, dst = field["offset"], field["destination"]
        require(field["kind"] in (2, 9) and field["addend"] == -4
                and out[pos:pos+4] == bytes(4), "PC32 or GOTPCREL field")
        struct.pack_into("<i", out, pos, dst + field["addend"] - (va + pos))
    return bytes(out)


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    links = PREV["relative_relocations"](image)
    layouts, old, slots, adapter = placements(image, links)
    _, extents, _ = PREV["fde_extents"](image)
    frames = {r["start"]: r for r in extents if r["section"] == ".text"}
    objects = {mode: Objects(out / mode) for mode in ("normal", "expanded")}
    previous = (WAVE / "bodies.bin").read_bytes()
    before, after, records, tables = bytearray(), bytearray(), [], {}
    companions = []

    def check(va, pair):
        o, s = pair
        code = o.symbol_bytes(s)
        raw = read_va(image, va, frames[va]["end"] - va)
        rels = [dict(offset=x, kind=k, width=4, addend=a) for x, k, a, _ in o.rels(s[2])]
        comparison = PREV["compare"](code, raw, rels)
        require(comparison["relocation_qualified"], f"unlinked {va:#x}")
        if va in old:
            pos = old[va]["source_offset"]
            require(code == previous[pos:pos+len(code)], "wave 4 object agreement")
        cfi = LIFE["program_frames"](image, frames[va], o, s)
        require(cfi["source_cie"] == cfi["target_cie"] and cfi["lsda"] is None, "CIE / LSDA")
        return dict(start=hex(va), symbol=s[0], source_sha256=sha(code), native_sha256=sha(raw),
                    comparison=comparison, unwind=cfi)

    # Source vtable positions in the four-field and two-field Debug derives.
    roles = {
        "&LockOrderingViolation": {43: "&LockLocation", 62: "LockLocation",
                                   76: "LockOrderWitness", 139: "pair"},
        "LockLocation": {70: "key", 110: "&CodeLocation"},
        "&LockLocation": {70: "key", 110: "&CodeLocation"},
        "LockOrderWitness": {70: "CodeLocation", 110: "&CodeLocation"},
    }
    sizes = {"pair": 64, "LockOrderWitness": 48, "LockLocation": 56, "&LockLocation": 8,
             "CodeLocation": 24, "&CodeLocation": 8, "key": 32}
    got = {"26debug_struct_field4_finish": 0x167f870, "11DebugStruct5field": 0x167d950,
           "name..LockIdRef$GT$3fmt": IDENTITY, "10PadAdapterNtB7_5Write9write_str": PAD[0],
           "4core3fmt5write": 0x1680500}
    pad_methods = ("write_str", "write_char", "write_fmt")
    for index, (addresses, labels, vtables) in enumerate(layouts):
        mode = "expanded" if index == 0 else "normal"
        units = objects[mode]
        sources = {"&LockOrderingViolation": units.find("Debug$GT$3fmt", 165)}
        writers = [units.find("PadAdapter", n) for n in (630, 95, 19)]
        require(all(marker in s[0] for marker, (_, s) in zip(pad_methods, writers, strict=True)),
                "padding writer method names")

        def binding(role, pos, kind, ref):
            if kind == 9:
                label = name(obj, ref)
                method = one(value for marker, value in got.items() if marker in label)
                if method == IDENTITY:
                    require(label == sources["key"][1][0], "pair and site key formatter")
                return slots[method], dict(source_symbol=label, method=hex(method))
            require(kind == 2, "PC32 data reference")
            blob, pointers = units.data(obj, ref)
            if not pointers:
                dst = labels[blob]
                require(read_va(image, dst, len(blob)) == blob, "literal")
                return dst, dict(text=blob.decode())
            if role in roles:
                field = roles[role][pos]
                dst = vtables[field]
                offset, rtype, add, callback = one(pointers)
                method = function(callback)
                require((offset, rtype, add) == (24, 1, 0) and sources.setdefault(field, method) == method,
                        "inconsistent source callback")
                targets, size = (addresses[field],), sizes[field]
            else:
                require(role in ("pair", "write_fmt"), "padding adapter owner")
                dst, targets, size = adapter, PAD, 24
                for j, ((offset, rtype, add, callback), writer) in enumerate(zip(pointers, writers, strict=True)):
                    require((offset, rtype, add) == (24+8*j, 1, 0) and function(callback) == writer,
                            "PadAdapter callback")
            require(blob == struct.pack("<3Q", 0, size, 8) + bytes(8*len(targets))
                    and read_va(image, dst, len(blob)) == blob, "source and target vtable bytes")
            require([links.get(a) for a in range(dst, dst+len(blob), 8)] == [None]*3 + list(targets),
                    "relative vtable relocations")
            tables[hex(dst)] = dict(bytes=blob.hex(), methods=[hex(t) for t in targets])
            return dst, dict(payload=size, methods=tables[hex(dst)]["methods"])

        # An owning vtable selects each child compiler symbol before any native
        # code bytes participate in comparison. Only the old FDE starts are inputs.
        todo = list(roles) + ["pair"]
        if index == 1:
            for j, role in enumerate(pad_methods):
                sources[role], addresses[role] = writers[j], PAD[j]
            todo.extend(pad_methods)
        for role in todo:
            obj, sym = sources[role]
            va = addresses[role]
            fields = []
            for pos, kind, add, ref in obj.rels(sym[2]):
                dst, evidence = binding(role, pos, kind, ref)
                fields.append(dict(offset=pos, kind=kind, addend=add, destination=dst, **evidence))
            raw = obj.symbol_bytes(sym)
            linked = materialize(raw, fields, va)
            rec = check(va, (obj, sym))
            require(sha(linked) == rec["native_sha256"], f"linked {role} at {va:#x}")
            # Link against another group's data or a shifted address, retaining the real opcodes.
            wrong = [dict(f) for f in fields]
            wrong[0]["destination"] = (layouts[(index+1) % 4][2]["&LockLocation"]
                                       if role == "&LockOrderingViolation" else fields[0]["destination"]+1)
            bad = materialize(raw, wrong, va)
            mismatch = [i for i, (x, y) in enumerate(zip(linked, bad, strict=True)) if x != y]
            require(mismatch and PREV["compare"](raw, bad, fields)["relocation_qualified"],
                    "control must pass masks and fail raw")
            rec.update(role=role, mode=mode, offset=len(after), length=len(raw), fields=fields,
                       wrong_destination=wrong[0]["destination"], wrong_mismatches=mismatch,
                       linked_sha256=sha(linked))
            records.append(rec)
            before.extend(raw)
            after.extend(linked)
        for role in ("CodeLocation", "&CodeLocation"):
            companions.append(check(addresses[role], sources[role]))
        identity_obj, identity_sym = sources["key"]
        require(identity_obj.symbol_bytes(identity_sym) == (NAME["HERE"] / "formatter.bin").read_bytes(),
                "existing LockIdRef formatter")
        print(f"Group {index+1}: {mode} import, {len(todo)} linked functions, 7 Debug vtables")

    require(len(records) == len({r["start"] for r in records}) == 23 and len(tables) == 29,
            "linked cohort")
    equal = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    print(f"{len(records)} distinct FDEs, {equal} raw equal before, {len(after)}/{len(after)} after")
    report = dict(target_sha256=sha(image), lockfile_sha256=sha((NAME["HERE"] / "Cargo.lock").read_bytes()),
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  vtables=tables, unlinked_sha256=sha(before), linked_sha256=sha(after),
                  raw_equal_before=equal, bytes=len(after), records=records, companions=companions)
    (out / "unlinked.bin").write_bytes(before)
    (out / "linked.bin").write_bytes(after)
    (out / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), result)
    for archive in ("unlinked.bin", "linked.bin"):
        require((HERE / archive).read_bytes() == (dest / archive).read_bytes(), archive)
    print("Both compiler archives and the comparison report reproduced")
