"""RE-008 #3928. Predict each Withdrawal reader without its own operands."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

SOURCE = ROOT / "research/work-items/RE-008-alt-staking-decoders"
STARTS = (0x1af18e0, 0x32c69f0, 0x49bf920)
SIZE = 6761
VISITORS = {716: 26, 814: 26, 1650: 26, 4433: 30, 4750: 40, 6051: 40, 5870: 40}
TABLES = ((0, 225), (900, 18), (972, 225))


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def fields(w):
    return [(r["offset"], r["type"], r["addend"]) for r in w["relocations"]]


def load():
    records = json.loads((SOURCE / "census.json").read_bytes())["windows"]
    originals = sorted((w for w in records if w["start"] in STARTS), key=lambda w: w["start"])
    check(tuple(w["start"] for w in originals) == STARTS, "reader census")
    raw = (SOURCE / "bodies.bin").read_bytes()
    sample = originals[0]
    source = raw[sample["offset"]:sample["offset"]+SIZE]
    refs = fields(sample)
    for row in originals:
        check(row["end"]-row["start"] == len(source) == SIZE and row["symbol"] == sample["symbol"]
              and row["body_sha256"] == digest(source) and fields(row) == refs, "shared compiler object")
    check(len(refs) == 72, "field count")
    end = 0
    for pos, kind, add in refs:
        check(pos >= end and kind in (2, 4, 9) and source[pos:pos+4] == bytes(4), "placeholder")
        end = pos + 4
    return source, refs, records


def destination(data, start, pos, add):
    return start + pos + struct.unpack_from("<i", data, pos)[0] - add


def search_table(ro, base, start, peers):
    # Each compiler relocation addresses the same aggregate with a different addend.
    def offsets(pc, table):
        result = []
        for off, count in TABLES:
            jumps = struct.unpack_from(f"<{count}i", ro, table-base+off)
            result.extend(table+off+d-pc for d in jumps)
        return result
    pattern, other = [offsets(p, t) for p, t in peers]
    check(pattern == other and all(0 <= x < SIZE for x in pattern), "peer tables")
    first = start + pattern[0] - base
    sum_size = max(off+4*count for off, count in TABLES)
    matches = []
    for index, (disp,) in enumerate(struct.iter_unpack("<i", memoryview(ro)[:len(ro)//4*4])):
        pos = 4*index
        if pos + sum_size <= len(ro) and disp == first-pos and offsets(start, base+pos) == pattern:
            matches.append(base+pos)
    check(len(matches) == 1, "unique table")
    return matches[0]


def masked_text(image):
    section = image.secs[".text"]
    base, off = section["address"], section["offset"]
    data = bytearray(image.data[off:off+section["size"]])
    for p in STARTS:
        check(image.fdes[p]["end"] == p+SIZE, "reader boundary")
        data[p-base:p-base+SIZE] = bytes(SIZE)
    return base, data


class Context:
    def __init__(self, image, records):
        self.base, self.text = masked_text(image)
        self.fdes = image.fdes
        ro = image.secs[".rodata"]
        self.robase = ro["address"]
        self.ro = image.data[ro["offset"]:ro["offset"]+ro["size"]]
        self.slots = image.slots
        self.train = defaultdict(dict)
        groups = defaultdict(list)
        for w in records:
            groups[w["body_sha256"]].append(w)
        for group in groups.values():
            starts = sorted(w["start"] for w in group)
            if len(group) != 3 or set(starts).intersection(STARTS):
                continue
            refs = fields(group[0])
            if not all(fields(w) == refs for w in group):
                continue
            for pos, kind, add in refs:
                targets = tuple(self.addr(s+pos, add) for s in starts)
                self.train[kind, add].setdefault(targets, (starts, pos))
        literals = {hex(self.robase+m.start()) for m in re.finditer(b"struct CWithdrawal with 2 elements", self.ro)}
        self.descriptors = []
        for addr, pointer in self.slots.items():
            if pointer in literals:
                at = image._offset(".data.rel.ro", addr)
                if struct.unpack_from("<Q", image.data, at+8)[0] == 34:
                    self.descriptors.append(addr)
        shard = json.loads((ROOT / "research/byte-windows/fp-staking.json").read_bytes())
        self.sequence = sorted(w["start"] for w in shard["windows"] if w["target"] == "node115"
                               and w["label"].startswith("CWithdrawal::visit_seq"))
        check(len(self.sequence) == 3, "sequence visitor census")
        self.incoming = set()
        for match in re.compile(b"[\\xe8\\xe9]").finditer(self.text,0,len(self.text)-4):
            dest = self.addr(self.base+match.start()+1)
            if dest in self.fdes:
                self.incoming.add(dest)

    def addr(self, pos, add=-4):
        return pos + struct.unpack_from("<i", self.text, pos-self.base)[0] - add

    def visitor(self, position, destinations):
        n = VISITORS[position]
        def signature(start):
            p = start-self.base
            check(self.text[p+n-3:p+n] == b"\x48\x8d\x05", "visitor lea")
            vtable = self.addr(start+n)
            formatter = int(self.slots[vtable+24], 16)
            check(self.fdes[formatter]["end"] == formatter+25, "visitor formatter")
            return self.text[p:p+n], self.addr(formatter+14), self.fdes[start]["end"]-start
        key, other = map(signature, destinations)
        check(key == other, "visitor peers")
        model, _, size = key
        matches = []
        for start, row in self.fdes.items():
            p = start-self.base
            if row["end"]-start != size or self.text[p:p+n] != model:
                continue
            vtable = self.addr(start+n)
            slot = self.slots.get(vtable+24)
            if not slot or not slot.startswith("0x") or int(slot, 16) not in self.fdes:
                continue
            if self.fdes[int(slot, 16)]["end"]-int(slot, 16) != 25:
                continue
            if signature(start) == key:
                matches.append(start)
        # Reject any direct-call or direct-jump byte-pattern witness outside the readers.
        candidates = sorted(set(matches)-self.incoming)
        check(len(candidates) == 3, "visitor ambiguity")
        expected = b"field identifier" if n == 26 else b"struct CWithdrawal"
        for start in candidates:
            table = self.addr(start+n)
            fn = int(self.slots[table+24], 16)
            at = fn-self.base
            check(self.text[at+11:at+14] == b"\x48\x8d\x35" and self.text[at+18] == 0xba,
                  "formatter operands")
            size, = struct.unpack_from("<I", self.text, at+19)
            off = self.addr(fn+14)-self.robase
            check(size == len(expected) and off >= 0 and self.ro[off:off+size] == expected,
                  "formatter text")
        return candidates, len(matches)


def predict(ctx, index, raw, refs, peers):
    start = STARTS[index]
    others = [i for i in range(3) if i != index]
    check(sorted(peers) == [STARTS[i] for i in others] and all(len(b) == SIZE for b in peers.values()),
          "held out reader")
    output = bytearray(raw)
    report, inferred, pending = [], {}, []
    counts = Counter()
    for pos, kind, add in refs:
        known = [destination(peers[STARTS[i]], STARTS[i], pos, add) for i in others]
        row = dict(offset=pos, kind=kind, addend=add)
        report.append(row)
        if known[0] == known[1]:
            dest, basis = known[0], "agreement"
        elif pos in (138, 200, 472):
            if pos == 138:
                tables = list(zip(sorted(peers), known))
                table = search_table(ctx.ro, ctx.robase, start, tables)
            check(known == [base for _, base in tables], "split table")
            dest, basis = table, "table"
        elif pos in VISITORS:
            found, row["matches"] = ctx.visitor(pos, known)
            missing = set(found) - set(known)
            check(len(missing) == 1 and len(set(known)) == 2, "visitor exclusion")
            dest, = missing
            check([found[i] for i in others] == known and found[index] == dest, "visitor ordering")
            basis = "visitor"
        elif pos == 4202:
            check([ctx.sequence[i] for i in others] == known, "sequence ordering")
            dest, basis = ctx.sequence[index], "sequence"
        elif pos in (5544, 5964):
            pending.append((row, known))
            continue
        else:
            matches = [(t, v) for t, v in ctx.train[kind, add].items() if [t[i] for i in others] == known]
            check(len(matches) == 1, "training ambiguity")
            triplet, (where, at) = matches[0]
            dest, basis = triplet[index], "sibling"
            row.update(witness=where, field=at)
        row.update(destination=dest, basis=basis)
        inferred[pos] = dest
        counts[basis] += 1
    for row, known in pending:
        candidates = []
        for i in range(3):
            left, right = ((inferred[p] if i == index else
                            destination(peers[STARTS[i]], STARTS[i], p, -4)) for p in (5551, 6505))
            dest, = [d for d in ctx.descriptors if left < d < right]
            candidates.append(dest)
        check([candidates[i] for i in others] == known, "descriptor peers")
        row.update(destination=candidates[index], basis="descriptor")
        counts["descriptor"] += 1
    check(counts == Counter(agreement=21, table=3, visitor=7, sequence=1, sibling=38, descriptor=2),
          "role totals")
    for row in report:
        pos = row["offset"]
        struct.pack_into("<i", output, pos, row["destination"] + row["addend"] - start - pos)
    return bytes(output), report


def calculate(image):
    raw, refs, records = load()
    ctx = Context(image, records)
    output, rows = bytearray(), []
    for index, start in enumerate(STARTS):
        peers = {a: image.body(a, SIZE) for a in STARTS if a != start}
        placed, log = predict(ctx, index, raw, refs, peers)
        target = image.body(start, SIZE)
        check(placed == target, "reader placement")
        rows.append(dict(start=start, offset=len(output), source_sha256=digest(raw),
                         linked_sha256=digest(placed), fields=log))
        output.extend(placed)
    return bytes(output), dict(target_sha256=uc.SHA256, records=rows)


if __name__ == "__main__":
    data, report = calculate(uc.load_target())
    check((HERE / "placed.bin").read_bytes() == data, "stored placement")
    check(json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_223_0204) == report, "report")
    print("Withdrawal readers: 216 placements, 20283/20283 raw equal")
