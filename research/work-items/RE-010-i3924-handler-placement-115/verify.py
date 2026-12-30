"""Static, target-assisted placement for the central arm-10 Rust object."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

ITEMS = ROOT / "research/work-items"
HANDLER = ITEMS / "RE-010-i3924-ad23-liquidate-handlers"
SELECTOR = ITEMS / "RE-010-i3924-ad23-liquidgroup-selectors"
PLAN = ITEMS / "RE-010-i3924-ad23-liquidate-plan"
CHILD = ITEMS / "RE-007-node115-child-netting-entry"
START, END = 0x262aa00, 0x262bb67


def _strict_object_pairs_217_2304(pairs):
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


def fields(rows, data):
    out = []
    end = 0
    for r in rows:
        p, k, a, n = (r[key] for key in ("offset", "kind", "addend", "symbol"))
        check(p >= end and data[p:p+4] == bytes(4) and k in (2, 4, 9) and a == -4, "placeholder")
        out.append((p, k, a, n))
        end = p+4
    return out


def inputs():
    # Never pass the target bytes, operand bindings or helper dictionary keys to predict.
    r, = json.loads((HANDLER / "records.json").read_bytes())["records"]
    raw = bytes.fromhex((HANDLER / "central.hex").read_text())
    check(len(raw) == END-START and digest(raw) == r["source_body_sha256"], "source")
    helpers = {}
    for info in r["helpers"].values():
        if "compiler" not in info:
            continue
        h = info["compiler"]
        data = bytes.fromhex(h["raw_hex"])
        helpers[h["symbol"]] = (data, fields(h["fields"], data))
    return raw, fields(r["relocations"], raw), helpers


def dest(data, start, pos):
    return start + pos + 4 + struct.unpack_from("<i", data, pos)[0]


def best(image, start, obj, tolerance=0):
    raw, refs = obj
    mask = {i for p, *_ in refs for i in range(p, p+4)}
    scores = []
    for addr, frame in image.fdes.items():
        if frame["end"]-addr != len(raw) or not (frame["end"] <= START or addr >= END):
            continue
        data = image.body(addr, len(raw))
        score = sum(x != y and i not in mask for i, (x, y) in enumerate(zip(data, raw)))
        if score <= tolerance:
            scores.append((score, abs(addr-start), addr))
    check(scores, "no matching FDE")
    scores.sort()
    score, _, selected = scores[0]
    tied = [a for s, _, a in scores if s == score]
    return selected, dict(size=len(raw), minimum=score, choices=[hex(a) for a in tied])


def peer(image):
    # Role positions in the separate ordered-set selector and its error path.
    model, = json.loads((CHILD / "records.json").read_bytes())["models"]
    base = int(model["address"], 16)
    check(base == 0x273f660 and image.fdes[base]["end"] == base+1720, "child FDE")
    body = image.body(base, 1720)
    check(digest(body) == model["target_body_sha256"], "child peer")
    kinds = {r["offset"]: r["kind"] for r in model["fields"]}
    result = {}
    for role, pos, k in (("vacant", 306, 4), ("asset", 706, 9), ("error", 803, 4),
                         ("dying", 1111, 4), ("location", 1610, 2), ("unwrap", 1616, 9),
                         ("text", 1632, 2), ("vtable", 1639, 2), ("site", 1646, 2),
                         ("result", 1662, 9), ("panic", 1685, 9), ("set", 1702, 4),
                         ("resume", 1710, 4)):
        check(kinds[pos] == k, "peer kind")
        result[role] = dest(body, base, pos)
    check(image.slots[result["vtable"]] == hex(result["error"]), "peer error vtable")
    return result


def registry(image, path, label):
    shard = ROOT / "research/byte-windows" / path
    w, = [r for r in json.loads(shard.read_bytes())["windows"]
          if r["label"].startswith(label) and r["target"] == "node115"]
    addr = w["start"]
    check(addr != START and image.fdes[addr]["end"] == w["end"], "anchor extent")
    check(digest(image.body(addr, w["end"]-addr)) == w["target_body_sha256"]
          == w["source"]["body_sha256"], "anchor digest")
    return addr


def tree_next(image, location):
    original, = json.loads((SELECTOR / "records.json").read_bytes())["records"]
    model, = [v for v in original["direct_helpers"].values() if "4next17h" in v["symbol"]]
    name, = [r["symbol"] for r in original["relocations"] if r["kind"] == 2]
    raw = bytes.fromhex(model["raw_hex"])
    refs = fields(model["fields"], raw)
    off, = [p for p, _, _, sym in refs if sym == name]
    _, scores = best(image, START, (raw, refs))
    choices = [int(a, 16) for a in scores["choices"]]
    addr, = [a for a in choices if dest(image.body(a, len(raw)), a, off) == location]
    return addr


def predict(image, obj):
    raw, refs, helpers = obj
    peers = peer(image)
    bindings, evidence, choices = {}, {}, {}

    def bind(name, addr, reason):
        check(bindings.setdefault(name, addr) == addr, "conflicting bindings")
        evidence.setdefault(name, reason)

    def select(part):
        name, = {n for _, _, _, n in refs if part in n}
        return name

    for part in ("16binary_search_by", "7present", "9has_vault", "resolver..Prepared", "resolver..Map"):
        name = select(part)
        addr, scores = best(image, START, helpers[name], 3 if part == "7present" else 0)
        choices[name] = scores
        bind(name, addr, "nearest best helper")
        if part in ("7present", "16binary_search_by"):
            continue
        body = image.body(addr, scores["size"])
        for p, _, _, nested in helpers[name][1]:
            bind(nested, dest(body, addr, p), "helper "+hex(addr))

    # The existing plan reconstruction was registered separately. Its unique
    # matching FDE selects the dynamic slot without using the central caller.
    plan, = json.loads((PLAN / "records.json").read_bytes())["records"]
    plan_body = bytes.fromhex((PLAN / "rebuilt.hex").read_text())
    candidate, scores = best(image, START, (plan_body, fields(plan["relocations"], plan_body)))
    check(len(scores["choices"]) == 1, "ambiguous plan")
    slot, = [s for s, p in image.slots.items() if p == hex(candidate)]
    bind(select("7prepare"), slot, "unique plan slot")
    bind(select("7reaches"), registry(image, "fp-exchange.json", "user link chain search, wider exchange state ("),
         "wider exchange link search")
    bind(select("6upsert"), registry(image, "fp-foundation.json", "foundation L1Map insert 20-byte key / BTreeSet<u64> ("),
         "map shape")
    # The independently documented risk-step edge, outside this selector.
    check(image.fdes[0x2bf2ed0]["end"] == 0x2bf2ed0+23556, "risk FDE")
    call = image.body(0x2bf7276, 5)
    check(call[0] == 0xe8, "risk call")
    trade = dest(call, 0x2bf7276, 1)
    check(image.fdes[trade]["end"]-trade == 6254, "worker extent")
    bind(select("5trade"), trade, "risk-step call")
    bind(select("9next_tree"), tree_next(image, peers["location"]), "shared iterator location")

    for part, role in (("5asset", "asset"), ("resolver..Error", "error"), ("12insert_entry", "vacant"),
                       ("10dying_next", "dying"), ("_Unwind_Resume", "resume"),
                       ("option13unwrap_failed", "unwrap"), ("result13unwrap_failed", "result"),
                       ("panic_in_cleanup", "panic")):
        bind(select(part), peers[role], "child "+role)
    left, = {n for _, _, _, n in refs if "BTreeMap" in n and "4drop" in n and n not in bindings}
    bind(left, peers["set"], "child set")
    # The compiler repeats the same three-argument Result unwrap sequence twice.
    data_names = [n for _, k, _, n in refs if k == 2]
    check(len(data_names) == 7 and data_names[1:4] == data_names[4:], "panic operands")
    for n, role in zip(data_names[:4], ("location", "text", "vtable", "site"), strict=True):
        bind(n, peers[role], "child "+role)

    out, log = bytearray(raw), []
    for p, k, a, n in refs:
        addr = bindings[n]
        struct.pack_into("<i", out, p, addr + a - (START+p))
        log.append(dict(offset=p, kind=k, destination=hex(addr), basis=evidence[n]))
    check(len(log) == 46 and len(bindings) == 28, "coverage")
    return bytes(out), dict(fields=log, candidates=choices)


def calculate(image):
    obj = inputs()
    placed, log = predict(image, obj)
    check(image.fdes[START]["end"] == END, "handler extent")
    actual = image.body(START, END-START)
    check(placed == actual, "handler placement")
    log.update(start=START, end=END, target_sha256=uc.SHA256, source_sha256=digest(obj[0]),
               linked_sha256=digest(placed), raw_before=sum(x == y for x, y in zip(obj[0], actual)),
               raw_after=len(placed))
    return placed, log


if __name__ == "__main__":
    data, report = calculate(uc.load_target())
    check((HERE / "linked.bin").read_bytes() == data, "stored body")
    check(json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_217_2304) == report, "stored audit")
    print("Central arm 10: 46 fields, 4277 -> 4455 raw-equal bytes")
