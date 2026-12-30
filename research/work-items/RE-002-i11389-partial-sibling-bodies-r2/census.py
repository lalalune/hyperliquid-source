"""Replace the compiled body of partly equal #115 windows with the body of an equal, already qualified window.

census.py             verify the stored records against the captured node
census.py --select    search all partial windows of the registry and write census.json
census.py --register  replace the selected windows in research/byte-windows*.json
"""
from collections import Counter, defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, load_registry, require  # noqa: E402
from byte_windows_io import replace_windows  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
MIN_LITERAL = 24
# The registry labels of the replaced windows are cut off. Method names completed from the symbol of the reused body.
COMPLETE = {
    "serde_core::de::impls::<impl serde_core::de::Deserialize for core::option::Op": "tion<T>>::deserialize",
    "<rmp_serde::encode::Tuple<W, C> as serde_core::ser::SerializeTuple>::": "serialize_element",
    "<serde_core::de::impls::<impl serde_core::de::Deserialize for alloc::ve": "c::Vec<T>>::deserialize::VecVisitor<T> as serde_core::de::Visitor>::visit_seq",
    "<alloc::collections::vec_deque::VecDeque<T, A> as core::ops::drop::Drop$": ">::drop",
    "<serde::private::de::content::TaggedContentVisitor<T> as serde_core::de.": "::Visitor>::visit_map",
    "primitive_types::serde::<impl serde_core::de::Deserialize for primitive_type": "s::_>::deserialize",
    "<&mut rmp_serde::encode::Serializer<W, C> as serde_core::ser::Se": "rializer>::serialize_newtype_variant",
    "<alloc::collections::vec_deque::VecDeque<T, A>::shrink_to::Guard<T, A>$u": " as core::ops::drop::Drop>::drop",
}


def digest(data):
    return sha256(data).hexdigest()


@lru_cache(None)
def raw(path):
    return (ROOT / path).read_bytes()


@lru_cache(None)
def parsed(path):
    return json.loads(raw(path))


@lru_cache(None)
def node():
    data = raw("artifacts/node/115/hl-node")
    require(digest(data) == NODE, "target digest")
    secs = {s["name"]: s for s in sections(data)}
    text, rela = secs[".text"], secs[".rela.dyn"]
    slots = {o: a for o, i, a in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if i & 0xFFFFFFFF == 8}
    return data, text["offset"] - text["address"], slots, {f["start"]: f["end"] for f in fde_extents(data)[1] if f["section"] == ".text"}


def body(source, length):
    data = raw(source["path"])
    if source["encoding"] == "hex":
        data = bytes.fromhex(data.decode())
    data = data[source.get("offset", 0):source.get("offset", 0) + source.get("length", length)]
    require(digest(data) == source["body_sha256"], "source digest")
    return data


def relocations(window):
    ref = window.get("relocations")
    if not ref:
        return None
    rows = parsed(ref["path"])
    for key in ref["pointer"]:
        rows = rows[key]
    return rows if isinstance(rows, list) else [rows]


def match(source, start, rows):
    """Comparison with the node at start, using the psABI relaxation each site needs; None if code differs."""
    data, shift, _, _ = node()
    target, out = data[start + shift:start + shift + len(source)], []
    for row in rows:
        row = dict(offset=row["offset"], width=4, kind=row.get("kind", row.get("type")), addend=row["addend"])
        o = row["offset"]
        if row["kind"] in (41, 42) and target[o - 2:o] != source[o - 2:o]:
            row["relaxation"] = "gotpcrelx-call" if source[o - 2:o] == b"\xff\x15" else "gotpcrelx-mov-lea"
        elif row["kind"] in (19, 22):
            return None
        out.append(row)
    try:
        result = compare(source, target, out)
    except ValueError:
        return None
    return (result, out) if result["relocation_qualified"] else None


def destination(start, row):
    """What the node refers to at this site, through the GOT where the code still loads from it."""
    data, shift, slots, _ = node()
    if row["kind"] == 23:
        return None
    at = start + row["offset"]
    value = at + struct.unpack_from("<i", data, at + shift)[0]
    if row["kind"] in (2, 4):
        return value - row["addend"]
    return value + 4 if "relaxation" in row else slots.get(value + 4)


def chain(window):
    while window:
        yield window
        window = window.get("prior_candidate")


def function(label):
    """Generic function named by a candidate label. Type arguments are dropped: the mismatch disproved them."""
    symbol = re.search(r"_ZN\S+", label)
    require(symbol is not None, "candidate symbol")
    name = re.sub(r"17h[0-9a-f]{16}E?$", "", symbol[0])
    if "drop_in_place" in name:
        return "core::ptr::drop_in_place", "rust-core"
    parts, rest = [], name[3:]
    while rest and rest[0].isdigit():
        n = re.match(r"\d+", rest)[0]
        parts.append(rest[len(n):len(n) + int(n)])
        rest = rest[len(n) + int(n):]
    text = "::".join(parts)
    for a, b in (("$LT$", "<"), ("$GT$", ">"), ("$u20$", " "), ("$RF$", "&"), ("$LP$", "("), ("$RP$", ")"), ("$C$", ", "), ("$u5b$", "["),
                 ("$u5d$", "]"), ("$u7b$", "{"), ("$u7d$", "}"), ("..", "::")):
        text = text.replace(a, b)
    text = re.sub(r"::h[0-9a-f]{10,16}$", "", re.sub(r"(^|::)_<", r"\1<", text))
    if text in COMPLETE:
        cut = text[:-1] if text[-1] in "$." else text[:-2] if text.endswith("$u") else text
        text = cut + COMPLETE[text]
    return text.replace(":::", "::"), None


def select():
    registry = load_registry(ROOT)
    partial = {w["id"] for w in parsed("research/catalogue/byte-coverage.json")["windows"]
               if w["target"] == "node115" and not w["relocation_qualified"]}
    windows = [w for w in registry["windows"] if w["target"] == "node115"]
    same = defaultdict(list)
    for w in windows:
        if w["id"] not in partial and w.get("comparison_mode") is None:
            same[w["end"] - w["start"]].append(w)
    frames, records, seen = node()[3], [], Counter()
    for w in sorted((w for w in windows if w["id"] in partial), key=lambda w: w["start"]):
        a, size, best = w["start"], w["end"] - w["start"], None
        seen["partial windows"] += 1
        if w.get("comparison_mode") or frames.get(a) != w["end"]:
            seen["not one complete FDE"] += 1
            continue
        # the generated coverage file can lag the registry: skip windows whose current source already qualifies
        if compare(body(w["source"], size), node()[0][a + node()[1]:w["end"] + node()[1]], relocations(w) or [])["relocation_qualified"]:
            seen["already qualified against its current source"] += 1
            continue
        for sibling in same[size]:
            for candidate in chain(sibling):
                rows = relocations(candidate)
                if rows is None or candidate["source"].get("length", size) != size:
                    continue
                found = match(body(candidate["source"], size), a, rows)
                if not found:
                    continue
                equal = sum(destination(a, r) == destination(sibling["start"], r) for r in found[1])
                key = equal, candidate is sibling, -abs(sibling["start"] - a)
                if best is None or key > best[0]:
                    best = key, sibling, candidate, found
                break
        if best is None:
            seen["no equal qualified body"] += 1
            continue
        (equal, _, _), sibling, candidate, (result, rows) = best
        literal = result["non_relocation_bytes"]
        if literal < MIN_LITERAL:
            seen["fewer than 24 literal bytes"] += 1
            continue
        old = compare(body(w["source"], size), node()[0][a + node()[1]:w["end"] + node()[1]], relocations(w) or [])
        name, dependency = function(w["label"])
        records.append(dict(
            id=w["id"], start=a, end=w["end"], function=name, dependency=dependency or w["dependency"],
            sibling_start=sibling["start"], source_path=candidate["source"]["path"], source_encoding=candidate["source"]["encoding"],
            source_offset=candidate["source"].get("offset", 0), source_body_sha256=candidate["source"]["body_sha256"],
            target_body_sha256=w["target_body_sha256"], literal_bytes=literal, raw_equal_bytes=result["raw_equal_bytes"],
            replaced_source_body_sha256=w["source"]["body_sha256"], replaced_differences=len(old["non_relocation_difference_offsets"]),
            equal_destinations=equal, relocations=rows))
    doc = dict(target_sha256=NODE, search=dict(seen), records=records)
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


def verify(doc):
    data, shift, _, frames = node()
    total = Counter()
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(frames.get(a) == b and frames.get(r["sibling_start"]) - r["sibling_start"] == b - a, "complete FDEs")
        source = body(dict(path=r["source_path"], encoding=r["source_encoding"], offset=r["source_offset"], length=b - a,
                           body_sha256=r["source_body_sha256"]), b - a)
        require(digest(data[a + shift:b + shift]) == r["target_body_sha256"], "target digest")
        result = compare(source, data[a + shift:b + shift], r["relocations"])
        require(result["relocation_qualified"] and result["raw_equal_bytes"] == r["raw_equal_bytes"]
                and result["non_relocation_bytes"] == r["literal_bytes"] >= MIN_LITERAL, "comparison")
        require(match(source, r["sibling_start"], r["relocations"]) is not None, "sibling comparison")
        require(sum(destination(a, x) == destination(r["sibling_start"], x) for x in r["relocations"]) == r["equal_destinations"], "destinations")
        total.update(windows=1, bytes=b - a, raw_equal_bytes=r["raw_equal_bytes"], relocations=len(r["relocations"]),
                     equal_destinations=r["equal_destinations"], replaced_differences=r["replaced_differences"],
                     **{r["dependency"]: 1, "distinct_bodies": 0})
    total["distinct_bodies"] = len({r["source_body_sha256"] for r in doc["records"]})
    return dict(total)


def windows(doc):
    """Replacement rows, without the record they replace."""
    return {r["id"]: dict(
        id=r["id"], component="foundation", dependency=r["dependency"], target="node115", start=r["start"], end=r["end"],
        label=f"{r['function']}, type not identified: same compiled body as {r['sibling_start']:#x}, "
              f"{r['equal_destinations']} of {len(r['relocations'])} destinations equal",
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=r["source_path"], encoding=r["source_encoding"], offset=r["source_offset"], length=r["end"] - r["start"],
                    body_sha256=r["source_body_sha256"]),
        source_kind="Rust 1.95.0 body of another registered window, reused for a copy of the same code",
        boundary_basis="Complete .eh_frame .text FDE, equal in length and in all bytes outside relocation fields",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"]) if r["relocations"] else None)
        for i, r in enumerate(doc["records"])}


def register(doc):
    rows, live = windows(doc), {w["id"]: w for w in load_registry(ROOT)["windows"]}
    for name, row in rows.items():
        old = live[name]
        if old["evidence"] == row["evidence"]:
            old = old["prior_candidate"]
        require(old["source"]["body_sha256"] == next(r for r in doc["records"] if r["id"] == name)["replaced_source_body_sha256"], "replaced window")
        row["prior_candidate"] = old
    rows = {k: {a: b for a, b in v.items() if b is not None} for k, v in rows.items()}
    pins = json.loads((ROOT / "research/byte-windows.json").read_bytes())["evidence_sha256"]
    pins[f"{REL}/census.json"] = digest((HERE / "census.json").read_bytes())
    for row in rows.values():
        require(digest((ROOT / row["source"]["path"]).read_bytes()) == pins[row["source"]["path"]], "pinned source")
    replace_windows(ROOT, rows, pins)
    print("replaced", len(rows), "windows")


if __name__ == "__main__":
    if "--select" in sys.argv:
        select()
    document = json.loads((HERE / "census.json").read_bytes())
    print("search", json.dumps(document["search"]))
    print("verified", json.dumps(verify(document), sort_keys=True))
    if "--register" in sys.argv:
        register(document)
