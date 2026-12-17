"""Inventory of node 115 functions with binary evidence of belonging to the fees component.

Reads the captured ELF and the byte-window registry. Nothing is executed.
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FEE_FILES = re.compile(r"l1/src/(fees/|raw_vlm\.rs|scaled_vlm\.rs)")
FEE_TYPES = frozenset("""AddCrossScaledVlm CollectedBuilderFees DailyScaledVlms Discount FeeRateMapSerde
FeeSchedule FeeTiers FeeTracker FeeTrial MmFees NewFeeSchedule RawVlm ReferralState ReferrerState
ScaledAndRawVlm ScaledVlm StakeDiscount StakeDiscountTiers SubBuilder UserFeeState VipFees""".split())
COUNTED = re.compile(r"(?:tuple )?struct (\w+) with \d+ elements?\Z")
EXPECTED = re.compile(r"(?:tuple )?struct (\w+)\Z")
REFS = re.compile(rb"(?=([\xe8\xe9]|\xff[\x15\x25]|[\x48-\x4f][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]))", re.S)


class Image:
    def __init__(self, data):
        self.data = data
        self.secs = {s["name"]: s for s in sections(data)}
        self.ends = {f["start"]: f["end"] for f in fde_extents(data)[1] if f["section"] == ".text"}
        self.order = sorted(self.ends)
        rela = self.secs[".rela.dyn"]
        self.relative = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            where, info, addend = struct.unpack_from("<QQq", data, off)
            if info & 0xffffffff == 8:
                self.relative[where] = addend
        self.bounds = sorted((s["address"], s["address"] + s["size"], s["offset"])
                             for s in self.secs.values() if s["address"] and s["type"] != 8)
        self.slots = collections.defaultdict(list)
        for slot, value in self.relative.items():
            if value in self.ends:
                self.slots[value].append(slot)
        self.scan()

    def offset(self, va):
        for lo, hi, off in self.bounds:
            if lo <= va < hi:
                return off + va - lo
        return None

    def scan(self):
        """Collect RIP-relative targets at every byte, so references can only be overcounted."""
        text = self.secs[".text"]
        base, blob = text["address"], self.data[text["offset"]:text["offset"] + text["size"]]
        self.uses, self.users = collections.defaultdict(set), collections.defaultdict(set)
        order, ends = self.order, self.ends
        self.names = self.expecting()
        # An Expected vtable without drop glue has no relocation at its base.
        bases = {slot - 0x18 for slot, value in self.relative.items() if value in self.names}
        wanted = set(self.relative) | set(ends) | bases
        for m in REFS.finditer(blob):
            at = m.start() + len(m[1])
            dest = base + at + 4 + int.from_bytes(blob[at:at + 4], "little", signed=True)
            if dest not in wanted or (len(m[1]) == 1 and dest not in ends):
                continue
            i = bisect.bisect_right(order, base + m.start()) - 1
            if i < 0 or base + at + 4 > ends[order[i]] or dest == order[i]:
                continue
            self.uses[order[i]].add(dest)
            self.users[dest].add(order[i])

    def callers(self, start):
        out = set(self.users.get(start, ()))
        for slot in self.slots.get(start, ()):
            out.update(self.users.get(slot, ()))
        return out

    def text_at(self, slot):
        """The string of a relocated (pointer, length) pair, as in a panic Location or a name."""
        ptr = self.relative.get(slot)
        off, at = self.offset(slot + 8), self.offset(ptr) if ptr else None
        if off is None or at is None:
            return None
        size = struct.unpack_from("<Q", self.data, off)[0]
        if not 5 < size < 120:
            return None
        raw = self.data[at:at + size]
        return raw.decode() if all(32 <= c < 127 for c in raw) else None

    def expecting(self):
        """Small functions that write one literal: lea rsi, [rip+text]; mov edx, len."""
        out = {}
        for start, end in self.ends.items():
            if not 12 <= end - start <= 40:
                continue
            off = self.offset(start)
            body = self.data[off:off + end - start]
            lea = re.search(rb"\x48\x8d\x35(....)", body, re.S)
            size = re.search(rb"\xba(....)", body, re.S)
            if lea is None or size is None:
                continue
            at = self.offset(start + lea.end() + struct.unpack("<i", lea[1])[0])
            count = struct.unpack("<I", size[1])[0]
            if at is None or not 3 < count < 120:
                continue
            raw = self.data[at:at + count]
            if all(32 <= c < 127 for c in raw):
                out[start] = raw.decode()
        return out


def direct_evidence(img):
    """Functions that load a fees panic Location or a fees serde type name."""
    ev = collections.defaultdict(set)
    for slot in img.relative:
        users = img.users.get(slot)
        text = img.text_at(slot) if users else None
        if text is None:
            continue
        m = COUNTED.match(text)
        if FEE_FILES.match(text) or (m and m[1] in FEE_TYPES):
            for f in users:
                ev[f].add(text)
    names = img.names
    for slot, value in img.relative.items():
        m = EXPECTED.match(names.get(value, ""))
        if m and m[1] in FEE_TYPES:
            # The pointer to expecting() sits 0x18 bytes into the dyn Expected vtable.
            for f in img.users.get(slot - 0x18, ()):
                ev[f].add("expecting " + names[value])
    return {f: sorted(v) for f, v in ev.items()}


def lea_text(img, start, end, size):
    found = []
    off = img.offset(start)
    body = img.data[off:off + end - start]
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)", body, re.S):
        at = img.offset(start + m.end() + struct.unpack("<i", m[1])[0])
        if at is not None:
            found.append(img.data[at:at + size])
    return found


def load_seeds(img, seeds):
    """Check the hand-listed starting points against the image and return them."""
    spec = seeds["core"]
    core = json.loads((ROOT / spec["source"]).read_text())[spec["pointer"]]
    out = {int(r["start"], 16): "fees-core" for r in core}
    for start, keys in seeds["struct_writers"].items():
        start = int(start, 16)
        texts = lea_text(img, start, img.ends[start], 40)
        for key in keys:
            if not any(t.startswith(key.encode()) for t in texts):
                raise ValueError(f"{start:#x}: key {key} is not loaded")
        out[start] = "fees-struct-writer"
    for root in seeds["field_roots"]:
        start, call = int(root["start"], 16), int(root["call"], 16)
        at = img.offset(call)
        if img.data[at] != 0xe8 or call + 5 + struct.unpack_from("<i", img.data, at + 1)[0] != start:
            raise ValueError(root["call"] + ": call target differs")
        parent = int(root["parent"], 16)
        if not parent <= call < img.ends[parent]:
            raise ValueError(root["call"] + ": call is outside the parent")
        if not any(t.startswith(root["key"].encode()) for t in lea_text(img, call - 0xc0, call, 40)):
            raise ValueError(root["call"] + ": key is not loaded before the call")
        out[start] = "fees-field-root"
    return out


def exclusive(img, seeds):
    """Grow the set with functions whose every caller is already in it."""
    owned, front = set(seeds), set(seeds)
    while front:
        near = set()
        for f in front:
            for dest in img.uses.get(f, ()):
                target = dest if dest in img.ends else img.relative.get(dest)
                if target in img.ends and target not in owned:
                    near.add(target)
        # A slot nobody loads directly, such as a vtable entry, can have unseen callers.
        front = {f for f in near if img.callers(f) and img.callers(f) <= owned
                 and all(img.users.get(slot) for slot in img.slots.get(f, ()))}
        owned |= front
    return owned


def build(img, windows, witness, seeds):
    registered = {w["start"]: w for w in windows if w["target"] == "node115"}
    evidence = direct_evidence(img)
    listed = load_seeds(img, seeds)
    disputed = {int(x, 16) for x in seeds["disputed"]}
    leads = {int(x, 16) for x in (HERE / "leads.txt").read_text().split()}
    fees = {s for s, w in registered.items() if w["component"] == "fees" and not w.get("dependency")}
    free = {s for s in evidence if s not in registered}
    owned = exclusive(img, (fees - disputed) | free | set(listed))
    rows, review = [], []
    for start in sorted(owned | leads):
        known = registered.get(start)
        if known is not None:
            if start not in fees and not known.get("dependency"):
                review.append({"start": hex(start), "bytes": img.ends[start] - start,
                               "component": known["component"], "id": known["id"]})
            continue
        if hex(start) in witness:
            kind = "other"
        elif start in free:
            kind = "fees-direct"
        elif start in listed:
            kind = listed[start]
        else:
            kind = "fees-exclusive" if start in owned else "open"
        row = {"start": hex(start), "bytes": img.ends[start] - start, "lead": start in leads, "class": kind,
               "callers": [hex(c) for c in sorted(img.callers(start))][:8]}
        if start in evidence:
            row["direct"] = evidence[start]
        if kind == "other":
            row["other_owner"] = witness[hex(start)]
        rows.append(row)
    return rows, review, sum(1 for f in evidence if f in registered)


def check_witness(img, witness):
    """Every other-owner decision names an address the function loads and the text there."""
    for start, w in witness.items():
        slot = int(w["loads"], 16)
        if slot not in img.uses[int(start, 16)] or img.text_at(slot) != w["text"]:
            raise ValueError(start + ": witness does not hold")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest mismatch")
    windows = byte_progress.load_registry(ROOT)["windows"]
    witness = json.loads((HERE / "other-owners.json").read_text())
    img = Image(data)
    check_witness(img, witness)
    seeds = json.loads((HERE / "seeds.json").read_text())
    rows, review, known = build(img, windows, witness, seeds)
    first = [w for w in windows if w["component"] == "fees" and w["target"] == "node115" and not w.get("dependency")]
    print("registered first-party fees windows", len(first), "bytes", sum(w["end"] - w["start"] for w in first))
    print("registered functions with direct fees evidence, any component or dependency", known)
    for name in ("fees-direct", "fees-core", "fees-struct-writer", "fees-field-root", "fees-exclusive", "other", "open"):
        part = [r for r in rows if r["class"] == name]
        print("unregistered", name, len(part), "bytes", sum(r["bytes"] for r in part),
              "of which leads", sum(r["lead"] for r in part))
    print("registered under another component but called only from fees", len(review),
          "bytes", sum(r["bytes"] for r in review), dict(collections.Counter(r["component"] for r in review)))
    if args.write:
        (HERE / "records.json").write_text(json.dumps({"target_sha256": SHA, "functions": rows, "review": review}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
