#!/usr/bin/env python3
"""RE-005: rebuild and link six node #115 bincode-fork container decoders whose elements own heap data.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     derive every destination again and relink the committed compiler output
  rebuild.py --rebuild   also recompile harness/ and require identical bodies and facts
  rebuild.py --write     --rebuild, then write the packet outputs

Destinations come from target metadata and from functions outside the measured set; a field without such
a basis stays masked and is listed. The captured binary is parsed, never executed.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-005-node115-bincode-fork-vec-encode-reloc-placements"
CROSS = HERE.parent / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements"
PINS = {PRIOR / "rebuild.py": "9985de31f1dbc552b238c7574784e4ea2ac5a8989cf57d676c6f3d735c1ac874", PRIOR / "facts.json": "5387a10ce5dd82f9acd2ea4b30ddb66544abba859ddb42e4c46f7b5a7f783383"}
WITH, VEC, SET = "15decode_vec_with", "65_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$bincode_fork..Decode", "BTreeSet"
# (target VA, codegen units, symbol fragment, size, alignment of the element or None, size of the element)
WINDOWS = [
    (0x232b4e0, 16, SET, 885, None, None, "BTreeSet<[u8; 20] newtype> decode"),
    (0x232c140, 1, WITH, 635, 8, 32, "Vec<(Box<[u8]>, Box<[u8]>)> decode through an element function"),
    (0x232dae0, 16, VEC, 591, 8, 16, "Vec<(Arc, Arc)> decode"),
    (0x5824570, 16, WITH, 716, 8, 400, "Vec<400-byte row> decode through an element function"),
    (0x5824f20, 16, WITH, 626, 8, 16, "Vec<(Arc, Arc)> decode through an element function"),
    (0x5825670, 16, WITH, 633, 8, 32, "Vec<(Box<[u8]>, Box<[u8]>)> decode through an element function"),
]
NEXT = 0x232dd30                        # unmatched outside decoder, first user of the slot that ends the run
PC32, PLT32, GOTPCREL = 2, 4, 9
# Out-of-line helpers of the element types. A unique equal body is not evidence for them: the only body equal to
# the compiled dying_next is 0x153c200, while 0x232b4e0 calls 0x2447f90 (same size, other block order).
HELPERS = ("drop_in_place", "core..ops..drop..Drop", "insert_entry", "dying_next", "drop_slow", "bincode_fork..Decode")


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path):
    data = path.read_bytes()
    check(sha(data) == PINS[path], f"pinned {path.parent.name}/{path.name}")
    return data


def stable(name):
    """Symbol without its section prefix and per-build hashes."""
    name = re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text.unlikely.").removeprefix(".text."))
    return re.sub(r"17h[0-9a-f]{16}E$", "E", name)


def compiled_facts():
    Object = runpy.run_path(str(CROSS / "rebuild.py"))["Object"]
    rows, bodies = [], b""
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        objects = {}
        for units in (1, 16):
            env = dict(os.environ, CARGO_TARGET_DIR=f"{tmp}/{units}", RUSTFLAGS="-C save-temps",
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path",
                            str(HERE / "harness/Cargo.toml")], check=True, env=env, capture_output=True)
            objects[units] = [Object(p.read_bytes()) for p in sorted(Path(tmp, str(units), "release/deps").glob("app-*.o"))]
        for va, units, fragment, size, align, element, label in WINDOWS:
            functions = [(name, obj, idx) for obj in objects[units] for name, kind, idx, value, n in obj.syms
                         if kind == 2 and idx and value == 0 and n == len(obj.section(idx))]
            found = [f for f in functions if fragment in f[0] and "bincode_fork" in f[0] and len(f[1].section(f[2])) == size]
            check(len(found) == 1, f"{len(found)} compiled bodies for {va:#x}")
            _, obj, idx = found[0]
            rels = []
            for off, kind, add, sym in sorted(obj.rel[idx]):
                name, stype, shndx, _, _ = obj.syms[sym]
                name = obj.section_name(shndx) if stype == 3 else name
                rel = dict(offset=off, type=kind, width=4, addend=add, symbol=re.sub(
                    r"^(\.data\.rel\.ro).*", r"\1", stable(name)))
                rels.append(rel)
            body = obj.section(idx)
            rows.append(dict(start=hex(va), label=label, codegen_units=units, element=element and dict(align=align, size=element),
                             source_offset=len(bodies), size=size, source_sha256=sha(body), relocations=rels))
            bodies += body
    return json.loads(json.dumps(dict(windows=rows), sort_keys=True)), bodies


class Linker:
    def __init__(self, facts, bodies):
        pinned(PRIOR / "rebuild.py")
        self.prior = runpy.run_path(str(PRIOR / "rebuild.py"))["Linker"](json.loads(pinned(PRIOR / "facts.json")))
        self.base, self.im, self.placer = self.prior.base, self.prior.im, self.prior.placer
        self.rows, self.bodies = facts["windows"], bodies
        self.measured = self.placer.measured
        self.measured |= {int(r["start"], 16) for r in self.rows}
        check(NEXT not in self.measured, "outside neighbour")
        # one layout table for this packet and the prior one
        self.layouts = self.prior.facts["grow_one"]
        for r in self.rows:
            if r["element"]:
                self.layouts[r["start"]] = r["element"]

    def body(self, row):
        out = self.bodies[row["source_offset"]:row["source_offset"] + row["size"]]
        check(sha(out) == row["source_sha256"], "compiled body")
        return out

    def ordered_slots(self):
        """The slot run that ends at NEXT, assigned to the measured first users in address order.

        Same rule as the prior packet, but anchored on one function that is still outside both measured sets."""
        shape = bytes.fromhex(runpy.run_path(str(PRIOR / "rebuild.py"))["GROW"]["body"])[:40]
        grows = lambda s: (d := self.im.relative.get(s)) in self.im.ends and self.im.body(d)[:40] == shape  # noqa: E731
        high, run = self.prior.neighbour_slot(NEXT), []
        while grows(high - 8 * (len(run) + 1)):
            run.insert(0, high - 8 * (len(run) + 1))
        users = [(rec["start"], rec["template"]) for rec, _ in self.prior.rows if rec["template"] in self.layouts]
        users += [(int(r["start"], 16), r["start"]) for r in self.rows if r["element"]]
        users = sorted(u for u in users if run and u[0] < NEXT)
        check(all(min(self.prior.slot_users(s), default=NEXT) >= NEXT for s in run), "an earlier outside first user")
        slots = {t: set(self.prior.grow_slots(t)) for _, t in users}
        fits = [c for c in itertools.combinations(users, len(run)) if all(s in slots[t] for (_, t), s in zip(c, run))]
        check(len(fits) == 1, f"{len(fits)} assignments of {len(run)} slots")
        return {va: slot for (va, _), slot in zip(fits[0], run)}

    def location(self, va):
        """The equal refund Location record whose outside users are nearest; the next record's must be far away."""
        copies = self.placer.location_copies(*(self.prior.refund[k] for k in ("path", "line", "column")))
        near = sorted((min(abs(self.im.owner(p) - va) for p in sites), c) for c in copies
                      if (sites := self.base.outside_users(c)))
        check(len(near) > 1 and near[0][0] < 0x4000 and near[1][0] > 0x400000, f"refund Location: {near}")
        return near[0][1]

    def scalar(self, va):
        """The u64 decoder copy whose outside call sites are nearest; the next copy's must be far away.

        The enclosing-range rule of the residual packet cannot apply to 0x232b4e0, the first caller of its copy."""
        near = sorted((min(abs(p - va) for p, o in self.im.callers(c) if o not in self.measured), c)
                      for c in self.base.scalar_copies(dict(pic_word_sha256=sha(self.placer.src[0x2cd7ac0]))))
        check(len(near) > 1 and near[0][0] < 0x4000 and near[1][0] > 0x400000, f"u64 decoder: {near}")
        return near[0][1]

    def plan(self, row, ordered):
        va, out = int(row["start"], 16), []
        for rel in row["relocations"]:
            kind, symbol, dest = rel["type"], rel["symbol"], None
            if symbol in self.placer.pinned:
                role, dest, why = "external", self.placer.pinned[symbol], "pinned external slot"
            elif kind == GOTPCREL and symbol in ("memcpy", "memcmp"):
                role, why = "external", "only GLOB_DAT slot"
                dest, = self.im.dynamic[symbol]
            elif kind == GOTPCREL and "grow_one" in symbol:
                role, slots = "grow_one", self.prior.grow_slots(row["start"])
                if len(slots) == 1:
                    dest, why = slots[0], "only slot that leads to the compiled body"
                elif dest := ordered.get(va):
                    why = "first-use slot order before an outside neighbour"
                else:
                    why = f"open: {len(slots)} slots lead to equal bodies"
            elif kind == PC32 and symbol == ".data.rel.ro":
                role, dest, why = "refund_location", self.location(va), "equal record with the nearest outside users"
            elif kind == PLT32 and "u64$u20$as$u20$bincode_fork..Decode" in symbol:
                role, dest, why = "u64_decoder", self.scalar(va), "full-body match with the nearest outside call sites"
            elif kind == PLT32 and any(h in symbol for h in HELPERS):
                role, why = "helper", "open: no independent evidence for this copy of the helper"
            else:
                raise ValueError(f"unclassified {symbol}")
            out.append((rel, role, dest, why))
        return out

    def plans(self):
        ordered = self.ordered_slots()
        return [self.plan(row, ordered) for row in self.rows]

    def equal(self, row, body, plan):
        return self.prior.equal(dict(start=int(row["start"], 16)), body, plan)

    def link(self):
        plans, linked, out = self.plans(), b"", []          # all destinations first
        for row, plan in zip(self.rows, plans):
            va, body = int(row["start"], 16), self.body(row)
            target = self.im.body(va)
            check(len(body) == len(target), "complete FDE")
            check(self.equal(row, body, plan), f"{row['start']} differs outside its open fields")
            code = self.prior.place(dict(start=va), body, plan)
            masked = [{k: r[k] for k in ("offset", "type", "width", "addend")} for r, _, d, _ in plan if d is None]
            out.append(dict(start=row["start"], end=hex(self.im.ends[va]), label=row["label"], bytes=len(code),
                            raw_equal=code == target, linked_offset=len(linked), source_sha256=sha(body),
                            linked_sha256=sha(code), target_sha256=sha(target), relocations=masked,
                            sites=[dict(offset=r["offset"], role=role, symbol=r["symbol"], destination=d and hex(d), basis=why)
                                   for r, role, d, why in plan]))
            linked += code
        return dict(target_sha256=self.base.v["SHA256"], windows=out, controls=self.controls(plans)), linked

    def controls(self, plans):
        """Each wrong input must be rejected outside the open fields."""
        n = dict(shifted=0, other_slot=0, other_location=0, other_decoder=0, body_flip=0)
        locations = self.placer.location_copies(*(self.prior.refund[k] for k in ("path", "line", "column")))
        decoders = self.base.scalar_copies(dict(pic_word_sha256=sha(self.placer.src[0x2cd7ac0])))
        for row, plan in zip(self.rows, plans):
            body = self.body(row)
            slots = {d for r, role, d, _ in plan if r["type"] == GOTPCREL and d}
            others = dict(external=("other_slot", slots), refund_location=("other_location", locations),
                          grow_one=("other_slot", slots | set(self.prior.grow_slots(row["start"])) if row["element"] else ()),
                          u64_decoder=("other_decoder", decoders))
            for i, (rel, role, dest, why) in enumerate(plan):
                if dest is None:
                    continue
                name, values = others[role]
                values = values if rel["type"] != PLT32 or role != "external" else ()
                for key, wrong in [("shifted", dest + 8)] + [(name, v) for v in values if v != dest]:
                    check(not self.equal(row, body, plan[:i] + [(rel, role, wrong, why)] + plan[i + 1:]), key)
                    n[key] += 1
            masked = {b for r, _, _, _ in plan for b in range(r["offset"], r["offset"] + 4)}
            for at in range(0, len(body), 7):               # every seventh byte outside relocation fields
                if at not in masked:
                    flipped = bytearray(body)
                    flipped[at] ^= 1
                    check(not self.equal(row, bytes(flipped), plan), "body flip")
                    n["body_flip"] += 1
        return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--check", "--rebuild", "--write"):
        mode.add_argument(flag, action="store_true")
    args = ap.parse_args()
    if args.check:
        facts, bodies = json.loads((HERE / "facts.json").read_bytes()), (HERE / "source-code.bin").read_bytes()
    else:
        facts, bodies = compiled_facts()
    report, linked = Linker(json.loads(json.dumps(facts, sort_keys=True)), bodies).link()
    for name, data in (("facts.json", (json.dumps(facts, indent=1, sort_keys=True) + "\n").encode()), ("source-code.bin", bodies),
                       ("linked-comparison.json", (json.dumps(report, indent=1, sort_keys=True) + "\n").encode()), ("linked-code.bin", linked)):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, f"{name} differs from committed output")
    for w in report["windows"]:
        done = sum(s["destination"] is not None for s in w["sites"])
        print(w["start"], w["bytes"], "raw_equal" if w["raw_equal"] else "open fields masked", f"{done}/{len(w['sites'])} placed")
    print("PASS rejected controls", json.dumps(report["controls"], sort_keys=True))


if __name__ == "__main__":
    main()
