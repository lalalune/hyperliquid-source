#!/usr/bin/env python3
"""RE-005: link 13 Vec<T> decoders and 6 encode_to_vec wrappers of bincode-fork in node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check     derive every destination again and relink the committed compiler output
  rebuild.py --rebuild   also recompile both source packets and require identical bodies and facts
  rebuild.py --write     --rebuild, then write the packet outputs

Bodies come from two earlier packets. Destinations come from target metadata and from functions outside
the measured set; a field without such a basis stays masked and is listed.
The captured binary is parsed, never executed.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
RESIDUAL = ITEMS / "RE-005-node115-bincode-fork-residual-reloc-placements"
VEC = ITEMS / "RE-005-i3929-serialization-vec-decode"
ENC = ITEMS / "RE-005-i3929-serialization-encode-to-vec-and-u8x20"
PINS = {
    VEC / "bodies.bin": "5ea4c4e2aa3d34a31db439f3227be90bb0f078c5de645af31c54435eaea4de43",
    VEC / "records.json": "e69b7559d18b6990311bcfd7e518717787d4c5de7a75d19a40524d2bec68f17f",
    ENC / "bodies.bin": "6aa92df31aa1cd576ad0a05163a9621fc040a69634ec9407134d3ceb2d115c35",
    ENC / "records.json": "55abf77aed464a85f4090e23a9243d684a2623c000373a48e555d32409ee3c2d",
    RESIDUAL / "rebuild.py": "75cb2523941ac5dbcad76a55f9c8e26142bc32937902ba0a10a002f4e2a918af",
    RESIDUAL / "linked-comparison.json": "67c4fd0db3c4b953ce7309c72c20a3e6b8ebb14db8b416fdafb746318dec3bcb",
}
# Compiled RawVec<T>::grow_one for a 24-byte element from the registered sysroot census. Alignment and size of T
# are the immediates at 40 and 46, so one body describes every layout.
GROW = dict(body="4156534883ec184889fb488b37488d04364883f80541be040000004c0f43f0488b57084889e741b80800000041b91800"
                 "00004c89f1e800000000833c24017414488b442408488943084c89334883c4185b415ec3488b7c2408488b742410ff1500000000",
            relocations=[{"offset": 54, "type": 4, "width": 4, "addend": -4}, {"offset": 96, "type": 9, "width": 4, "addend": -4}], align=40, size=46)
ALREADY_LINKED = 0x2787fd0              # registered raw-equal by the cross-CGU packet
# Unmatched neighbours outside the measured set; each is the first user of one grow_one slot.
BEFORE, AFTER = 0x232c140, 0x232dae0
U64 = 0x2cd7ac0                         # compiled u64 decoder in the cross-CGU packet
PC32, PLT32, GOTPCREL = 2, 4, 9


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path):
    data = path.read_bytes()
    check(sha(data) == PINS[path], f"pinned {path.parent.name}/{path.name}")
    return data


def sources():
    """(record, compiled body) of the 19 bodies, in address order."""
    out = []
    for packet in (VEC, ENC):
        doc, bodies = json.loads(pinned(packet / "records.json")), pinned(packet / "bodies.bin")
        for i, rec in enumerate(doc["records"]):
            if rec["start"] == ALREADY_LINKED:
                continue
            body = bodies[rec["source_offset"]:rec["source_offset"] + rec["length"]]
            check(sha(body) == rec["source_body_sha256"], "compiled body")
            out.append((dict(rec, packet=packet.name, index=i), body))
    return sorted(out, key=lambda x: x[0]["start"])


def stable(name):
    """Symbol without its per-build hash."""
    return re.sub(r"17h[0-9a-f]{16}E$", "E", name.removeprefix(".text.unlikely.").removeprefix(".text."))


def compiled_facts():
    """Recompile both packets; record relocation symbols and the element layout passed to grow_one."""
    Object = runpy.run_path(str(ITEMS / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py"))["Object"]
    facts = dict(symbols={}, grow_one={})
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for packet in (VEC, ENC):
            pinned(packet / "records.json")
            out = Path(tmp) / packet.name
            runpy.run_path(str(packet / "rebuild.py"))["compile_templates"](target_dir=out)
            functions = {}
            for path in sorted((out / "release/deps").glob("app-*.o")):
                obj = Object(path.read_bytes())
                for name, kind, idx, value, size in obj.syms:
                    if kind == 2 and idx and value == 0 and size == len(obj.section(idx)):
                        functions[name] = obj, idx
            for rec, body in sources():
                if rec["packet"] != packet.name:
                    continue
                found = [(o, i) for o, i in functions.values() if o.section(i) == body
                         and [r[:3] for r in sorted(o.rel[i])] ==
                         [(r["offset"], r["type"], r["addend"]) for r in rec["relocations"]]]
                check(found, f"recompiled body {rec['start_hex']}")
                obj, idx = found[0]
                names = []
                for off, kind, add, sym in sorted(obj.rel[idx]):
                    name, stype, shndx, _, _ = obj.syms[sym]
                    names.append(re.sub(r"\.\d+$", "", obj.section_name(shndx)) if stype == 3 and kind == PC32 else stable(
                        obj.section_name(shndx) if stype == 3 else name))
                    if "grow_one" in name:
                        g, j = functions[name]
                        code = g.section(j)         # push rax; mov rsi,[rdi]; mov edx,align; mov ecx,size
                        check(len(code) == 48 and (code[:5], code[9:10]) == (b"\x50\x48\x8b\x37\xba", b"\xb9"), "grow_one")
                        align, size = struct.unpack("<IxI", code[5:14])
                        facts["grow_one"][rec["template"]] = dict(align=align, size=size)
                facts["symbols"][rec["start_hex"]] = names
    return json.loads(json.dumps(facts, sort_keys=True))


class Linker:
    def __init__(self, facts):
        pinned(RESIDUAL / "rebuild.py")
        self.base = runpy.run_path(str(RESIDUAL / "rebuild.py"))["Linker"]()
        self.im, self.placer, self.facts = self.base.im, self.base.placer, facts
        self.refund = json.loads(pinned(RESIDUAL / "linked-comparison.json"))["source_lines"]["refund"]
        self.rows = sources()
        check(len(self.rows) == 19, "19 bodies")
        self.starts = {rec["start"] for rec, _ in self.rows}
        self.placer.measured |= self.starts             # same set object as base.measured
        check(self.starts <= self.base.measured, "measured bodies must not be evidence")

    def grow_slots(self, template):
        """GOT slots that lead to a complete target FDE equal to the compiled grow_one for this layout."""
        body = bytearray.fromhex(GROW["body"])
        for key, value in self.facts["grow_one"][template].items():
            struct.pack_into("<I", body, GROW[key], value)
        return sorted(s for va in self.im.hits(bytes(body), GROW["relocations"]) for s in self.im.got_targets[va])

    def slot_users(self, slot):
        """Outside functions that call, jump through or load slot."""
        data, off = self.im.data, self.im.off
        return {self.im.owner(p) for p in self.im._fields(".text", slot - 4)
                if data[off(p) - 2:off(p)] in (b"\xff\x15", b"\xff\x25") or
                (data[off(p) - 3] in (0x48, 0x4c) and data[off(p) - 2] == 0x8b and data[off(p) - 1] & 0xc7 == 5)} - self.base.measured - {None}

    def neighbour_slot(self, va):
        """The grow_one slot called by an unmatched outside Vec<T> decoder, of any element layout."""
        shape = bytes.fromhex(GROW["body"])
        body, out = self.im.body(va), set()
        for m in re.finditer(rb"\xff\x15", body[:-5]):
            slot = va + m.start() + 6 + struct.unpack_from("<i", body, m.start() + 2)[0]
            dest = self.im.relative.get(slot)
            if dest in self.im.ends and self.im.ends[dest] - dest == len(shape) \
                    and self.im.body(dest)[:GROW["align"]] == shape[:GROW["align"]]:
                out.add(slot)
        check(len(out) == 1, f"grow_one slot of {va:#x}")
        return out.pop()

    def ordered_slots(self):
        """The linker numbers GOT slots by first use, in section order. Two outside neighbours fix both ends of a run
        of slots that no outside function before AFTER uses, so measured bodies are the first users. The element
        layouts behind those slots must fit the measured bodies, in order, in exactly one way."""
        low, high = self.neighbour_slot(BEFORE), self.neighbour_slot(AFTER)
        out = {}
        for run, lo, hi in (([low - 8], 0, BEFORE), (list(range(low + 8, high, 8)), BEFORE, AFTER)):
            bodies = [rec for rec, _ in self.rows if rec["template"] in self.facts["grow_one"] and lo < rec["start"] < hi]
            check(all(min(self.slot_users(s), default=AFTER) >= AFTER for s in run), "an earlier outside first user")
            fits = [c for c in itertools.combinations(bodies, len(run))
                    if all(s in self.grow_slots(r["template"]) for r, s in zip(c, run))]
            check(len(fits) == 1, f"{len(fits)} assignments of {len(run)} slots")
            out.update({rec["start"]: slot for rec, slot in zip(fits[0], run)})
        return out

    def plan(self, rec, ordered):
        """(relocation, role, destination or None, basis)"""
        out = []
        for rel, symbol in zip(rec["relocations"], self.facts["symbols"][rec["start_hex"]], strict=True):
            dest, kind = None, rel["type"]
            if symbol in self.placer.pinned:
                role, dest, why = "external", self.placer.pinned[symbol], "pinned external slot"
            elif kind == PLT32 and "u64$u20$as$u20$bincode_fork..Decode" in symbol:
                role, why = "u64_decoder", "full-body match whose outside call sites enclose this body"
                dest = self.base.scalar(dict(start=rec["start"], pic_word_sha256=sha(self.placer.src[U64])))
            elif kind == PC32 and symbol.startswith(".data.rel.ro"):
                role, why = "refund_location", "equal record used by the four nearest outside users"
                dest = self.location(rec["start"])
            elif kind == GOTPCREL and "grow_one" in symbol:
                role = "grow_one"
                if dest := ordered.get(rec["start"]):
                    why = "first-use slot order between two outside neighbours"
                else:
                    why = f"open: {len(self.grow_slots(rec['template']))} slots lead to equal bodies"
            elif kind == PLT32 and ("T72A8Dir" in symbol or "Encode" in symbol or "encode" in symbol):
                role, why = "element_codec", "open: the harness uses a stand-in element type"
            else:
                raise ValueError(f"unclassified {symbol}")
            out.append((rel, role, dest, why))
        return out

    def location(self, va):
        """Of the equal refund Location records, the one the four nearest outside users share."""
        copies = self.placer.location_copies(*(self.refund[k] for k in ("path", "line", "column")))
        users = {(self.im.owner(p), c) for c in copies for p in self.base.outside_users(c)}
        near = sorted(users, key=lambda u: abs(u[0] - va))[:4]
        check(len(near) == 4 and len({c for _, c in near}) == 1, f"refund Location at {va:#x}: {near}")
        return near[0][1]

    def place(self, rec, body, plan):
        code = bytearray(body)
        for rel, _, dest, _ in plan:
            at = rel["offset"]
            check(rel["width"] == 4 and code[at:at + 4] == bytes(4), "empty RELA field")
            if dest is not None:
                struct.pack_into("<i", code, at, dest + rel["addend"] - (rec["start"] + at))
        return bytes(code)

    def equal(self, rec, body, plan):
        code, target, open_bytes = self.place(rec, body, plan), self.im.body(rec["start"]), set()
        for rel, _, dest, _ in plan:
            if dest is None:
                open_bytes |= set(range(rel["offset"], rel["offset"] + 4))
        return len(code) == len(target) and all(a == b for i, (a, b) in enumerate(zip(code, target)) if i not in open_bytes)

    def plans(self):
        ordered = self.ordered_slots()
        return [self.plan(rec, ordered) for rec, _ in self.rows]

    def link(self):
        plans = self.plans()                             # all destinations first
        linked, rows = b"", []
        for (rec, body), plan in zip(self.rows, plans):
            check(self.im.ends[rec["start"]] == rec["end"], "complete FDE")
            code, target = self.place(rec, body, plan), self.im.body(rec["start"])
            check(self.equal(rec, body, plan), f"{rec['start_hex']} differs outside its open fields")
            masked = [{k: r[k] for k in ("offset", "type", "width", "addend")} for r, _, d, _ in plan if d is None]
            rows.append(dict(id=rec["id"], start=rec["start_hex"], end=rec["end_hex"], bytes=len(code),
                             source=f"{rec['packet']}#{rec['index']}", raw_equal=code == target, linked_offset=len(linked),
                             source_sha256=sha(body), linked_sha256=sha(code), target_sha256=sha(target), relocations=masked,
                             sites=[dict(offset=r["offset"], role=role, destination=d and hex(d), basis=why)
                                    for r, role, d, why in plan]))
            linked += code
        return dict(target_sha256=self.base.v["SHA256"], refund_location=self.refund, windows=rows,
                    controls=self.controls(plans)), linked

    def controls(self, plans):
        """Each wrong input must be rejected outside the open fields."""
        n = dict(shifted=0, other_slot=0, other_decoder=0, other_location=0, body_flip=0)
        locations = self.placer.location_copies(*(self.refund[k] for k in ("path", "line", "column")))
        decoders = self.base.scalar_copies(dict(pic_word_sha256=sha(self.placer.src[U64])))
        for (rec, body), plan in zip(self.rows, plans):
            external = {d for _, role, d, _ in plan if role == "external" and d > 0x64df000}
            others = {"u64_decoder": ("other_decoder", decoders), "refund_location": ("other_location", locations),
                      "external": ("other_slot", external), "grow_one": (
                          "other_slot", self.grow_slots(rec["template"]) if rec["template"] in self.facts["grow_one"] else ())}
            for i, (rel, role, dest, why) in enumerate(plan):
                if dest is None:
                    continue
                name, values = others[role]
                for key, wrong in [("shifted", dest + 8)] + [(name, v) for v in values if v != dest]:
                    check(not self.equal(rec, body, plan[:i] + [(rel, role, wrong, why)] + plan[i + 1:]), key)
                    n[key] += 1
            check(not self.equal(rec, bytes([body[0] ^ 1]) + body[1:], plan), "body flip")
            n["body_flip"] += 1
        return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--check", "--rebuild", "--write"):
        mode.add_argument(flag, action="store_true")
    args = ap.parse_args()
    facts = json.loads((HERE / "facts.json").read_bytes()) if args.check else compiled_facts()
    report, linked = Linker(facts).link()
    for name, data in (("facts.json", (json.dumps(facts, indent=1, sort_keys=True) + "\n").encode()),
                       ("linked-comparison.json", (json.dumps(report, indent=1, sort_keys=True) + "\n").encode()),
                       ("linked-code.bin", linked)):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, f"{name} differs from committed output")
    for w in report["windows"]:
        done = sum(s["destination"] is not None for s in w["sites"])
        print(w["start"], w["bytes"], "raw_equal" if w["raw_equal"] else "open fields masked", f"{done}/{len(w['sites'])} placed")
    print("PASS rejected controls", json.dumps(report["controls"], sort_keys=True))


if __name__ == "__main__":
    main()
