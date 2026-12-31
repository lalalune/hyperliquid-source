"""Predict the 33 plan fields from other FDEs, with all plan bytes withheld."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

SOURCE = ROOT / "research/work-items/RE-010-i3924-ad23-liquidate-plan"
START, END = 0x3ddbe40, 0x3ddc57e


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def candidates(shard, label):
    docs = json.loads((ROOT / "research/byte-windows" / (shard + ".json")).read_bytes())
    return [w for w in docs["windows"] if w["target"] == "node115" and label in w["label"]]


def body(image, addr):
    end = image.fdes[addr]["end"]
    check(end <= START or addr >= END, "plan read")
    return image.body(addr, end-addr)


def registered(image, row):
    addr = row["start"]
    check(image.fdes[addr]["end"] == row["end"] and
          digest(body(image, addr)) == row["target_body_sha256"], "anchor identity")
    return addr


def reference(buf, addr, pos):
    return addr + pos + 4 + struct.unpack_from("<i", buf, pos)[0]


def call(image, addr, pos, got=False):
    buf = body(image, addr)
    if got:
        check(buf[pos-2:pos] in (b"\xff\x15", b"\xff\x25") or buf[pos-3:pos] == b"\x4c\x8b\x25", "GOT peer "+hex(addr)+" "+hex(pos)+" "+buf[pos-3:pos].hex())
    else:
        check(buf[pos-1] in (0xe8, 0xe9), "direct peer "+hex(addr)+" "+hex(pos))
    return reference(buf, addr, pos)


def project(raw, fields):
    result = []
    end = 0
    for r in fields:
        p, k, a, name = (r[key] for key in ("offset", "kind", "addend", "symbol"))
        check(p >= end and k in (2, 4, 9) and a == -4 and raw[p:p+4] == bytes(4), "compiler field")
        result.append((p, k, name))
        end = p+4
    return raw, result


def inputs():
    # Do not use the address keys, observed operands or linked bytes.
    record, = json.loads((SOURCE / "records.json").read_bytes())["records"]
    data = bytes.fromhex((SOURCE / "rebuilt.hex").read_text())
    check(len(data) == END-START and digest(data) == record["source_body_sha256"], "source")
    helpers = {}
    for info in record["helpers"].values():
        if "compiler" in info:
            c = info["compiler"]
            helpers[c["symbol"]] = project(bytes.fromhex(c["raw_hex"]), c["fields"])
    return project(data, record["relocations"]), helpers


def masked_matches(image, obj):
    raw, refs = obj
    mask = {offset + i for offset, *_ in refs for i in range(4)}
    matches = []
    for addr, frame in image.fdes.items():
        if frame["end"]-addr == len(raw) and (addr >= END or frame["end"] <= START):
            data = body(image, addr)
            if all(i in mask or x == y for i, (x, y) in enumerate(zip(raw, data))):
                matches.append(addr)
    return sorted(matches, key=lambda x: (abs(x-START), x))


def user_slots(image):
    users = candidates("dep-rust-alloc-02", "VecVisitor<alt_state_decode::User>")
    check(len(users) == 3, "user visitor count")
    pairs = {(call(image, registered(image, w), 0x41, True), call(image, w["start"], 0x1b2, True))
             for w in users}
    check(len(pairs) == 1, "visitor disagreement")
    allocate, grow = pairs.pop()
    check(grow in image.slots and allocate in image.slots and grow != allocate, "missing slot")
    copies = sorted(p for p, value in image.slots.items() if value == image.slots[grow])
    return allocate, grow, copies


def predict(image, obj):
    (raw, fields), helpers = obj
    symbols = {n for _, _, n in fields}
    addresses, reasons, audit = {}, {}, {}

    def name(fragment):
        match, = [s for s in symbols if fragment in s]
        return match

    def bind(symbol, addr, reason):
        check(symbol in symbols and addresses.setdefault(symbol, addr) == addr, "symbol conflict")
        reasons.setdefault(symbol, reason)

    def follow(symbol, addr):
        for pos, kind, target in helpers[symbol][1]:
            if target in symbols:
                bind(target, call(image, addr, pos, kind == 9), "helper " + hex(addr))

    # The spot tracker uses the same key and value layout and picks one
    # search implementation out of many identical masked bodies.
    tracker, = candidates("fp-risk", "Spot per-user token set insertion")
    search = name("16binary_search_by")
    where = call(image, registered(image, tracker), 0xf5)
    choices = masked_matches(image, helpers[search])
    check(where in choices, "tracker search")
    audit["search_choices"] = [hex(p) for p in choices]
    bind(search, where, "spot tracker")
    follow(search, where)

    malloc, grow, slots = user_slots(image)
    bind("_rjem_malloc", malloc, "user visitors")
    bind(name("8grow_one"), grow, "user visitors")
    audit["grow_aliases"] = [hex(p) for p in slots]

    # Each of these matches supplies both row releases. Require their
    # shared compiler symbols to select the very same linked addresses.
    for key in ("resolver..OwnedRows", "resolver..Map$LT$$u5b$"):
        symbol = name(key)
        choices = masked_matches(image, helpers[symbol])
        audit[key] = [hex(p) for p in choices]
        bind(symbol, choices[0], "nearest masked body")
        follow(symbol, choices[0])

    outer = name("btree..map..IntoIter")
    follow(outer, addresses[outer])
    deque = addresses[name("vec_deque..VecDeque$LT$T$C$A$GT$$u20$as")]
    nested = name("btree..map..BTreeMap")
    tree = call(image, deque, 0x22d)
    check(tree == call(image, deque, 0x24d), "nested drop")
    bind(nested, tree, "deque cleanup")
    follow(nested, tree)
    check(call(image, deque, 0x127) == call(image, deque, 0x1e7) == call(image, tree, 0x77), "tree cursor")
    bind(name("16panic_in_cleanup"), call(image, deque, 0x238, True), "deque cleanup")

    prepared, = candidates("foundation-map-before-vector20", "Map before vector: map at +24, vector at +0")
    prepared_at = registered(image, prepared)
    bind(name("resolver..Prepared"), prepared_at, "prepared layout")
    put, = candidates("fp-foundation", "foundation L1Map<u64, [u8; 20]>::insert")
    put_at = registered(image, put)
    bind(name("6upsert"), put_at, "output map layout")
    leaf = call(image, prepared_at, 0x97)
    check(call(image, put_at, 0x147) == call(image, put_at, 0x327) == leaf, "output map cursor")
    # Candidate enumeration uses E8/E9 byte patterns. Verify the selected site.
    rows = []
    for w in candidates("dep-rust-core-02", "MapOrDeque"):
        addr = w["start"]
        data = body(image, addr)
        if any(data[i] in (0xe8, 0xe9) and reference(data, addr, i+1) == leaf for i in range(len(data)-4)):
            rows.append(w)
    rows.sort(key=lambda w: (abs(w["start"]-START), w["start"]))
    chosen = registered(image, rows[0])
    check(call(image, chosen, 0x87) == leaf, "output map drop")
    bind(name("resolver..Map$LT$u64"), chosen, "nearest shared cursor")
    audit["map_drop_choices"] = [hex(w["start"]) for w in rows]
    error, = candidates("dep-rust-alloc-01", "alloc::alloc::handle_alloc_error")
    error_at = registered(image, error)
    slot, = [p for p, value in image.slots.items() if value == hex(error_at)]
    bind(name("18handle_alloc_error"), slot, "unique allocation error slot")

    check(len(fields) == 33 and len(addresses) == len(symbols) == 18, "role count")
    result, log = bytearray(raw), []
    for p, kind, symbol in fields:
        dest = addresses[symbol]
        struct.pack_into("<i", result, p, dest - 4 - START - p)
        log.append(dict(offset=p, kind=kind, destination=hex(dest), basis=reasons[symbol]))
    audit["fields"] = log
    return bytes(result), audit


def calculate(image):
    obj = inputs()
    linked, report = predict(image, obj)
    check(image.fdes[START]["end"] == END and image.body(START, END-START) == linked, "placement")
    report.update(target_sha256=uc.SHA256, start=START, end=END, source_sha256=digest(obj[0][0]),
                  linked_sha256=digest(linked), raw_before=sum(x == y for x, y in zip(linked, obj[0][0])),
                  raw_after=len(linked))
    return linked, report


if __name__ == "__main__":
    b, report = calculate(uc.load_target())
    check(b == (HERE / "linked.bin").read_bytes(), "stored bytes")
    check(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_222_0134), "report")
    print("Plan: 33 fields placed, 1736 -> 1854 raw-equal bytes")
