"""Audit published translations of the three #115 transport compiler packets."""
import hashlib
import json
from pathlib import Path
from struct import pack

from byte_progress import compare
from elf_index import sections


def _build_time_owner(w):
    """The window under the owner it had when this packet was built (RE-001 moved-windows.tsv)."""
    import sys
    sys.path.append(str(Path(__file__).resolve().parents[2] / "RE-001-node115-function-owners"))
    from moved import restore
    return restore([dict(w)])[0]


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def number(n):
    return int(n, 0) if isinstance(n, str) else n


def field(row, *names):
    return next(row[k] for k in names if k in row)


def replay(row, source, target, fields):
    """Recompute only recorded compiler relocations from the saved destinations."""
    original = field(row, "prior_source_sha256", "prior_source_body_sha256", "unlinked_sha256")
    require(original == digest(source), "placement prior source")
    pending = {r["offset"]: r for r in fields}
    require(len(pending) == len(fields), "duplicate field")
    out = bytearray(source)
    placed = field(row, "placements", "placed_fields", "placed_relocations")
    for item in placed:
        o = item["offset"]
        require(o in pending, "missing or repeated compiler field")
        rel = pending.pop(o)
        require(rel["kind"] in (2, 4, 9) and rel["width"] == 4 and rel["addend"] == -4
                and source[o:o + 4] == bytes(4), "unsupported compiler field")
        require(all(item.get(k, v) == v for k, v in rel.items()), "field identity")
        dest = number(field(item, "dest", "destination_va", "target_va", "destination"))
        disp = dest + rel["addend"] - (row["start"] + o)
        encoded = pack("<i", disp)
        require(encoded == target[o:o + 4] and item.get("encoded_hex", encoded.hex()) == encoded.hex()
                and item.get("disp", disp) == item.get("disp32", disp) == disp, "PC-relative operand")
        out[o:o + 4] = encoded
    rest = field(row, "remaining_relocations", "relocations")
    require(rest == list(pending.values()), "surviving relocations")
    result = compare(bytes(out), target, rest)
    require(result["relocation_qualified"] and result["raw_equal_bytes"] ==
            field(row, "raw_equal_after", "raw_equal_bytes_after", "raw_equal_bytes")
            and (out == target) == field(row, "raw_equal", "full_raw_equal"), "placement comparison")
    require(digest(out) == field(row, "placed_sha256", "source_body_sha256"), "placed digest")
    return bytes(out), rest


def authenticate(packet, r, hits, target, read):
    s, e = r["start"], r["end"]
    n = e - s
    wave = {"-byte-matches": 7, "-wave2-byte-matches": 8, "-wave3-byte-matches": 9}[
        packet.name.removeprefix("RE-005-node115-transport-runtime-logic")]
    owner = f'node115-fp-w{wave}-{r["component"]}-{s:x}'
    _, w = hits[f'research/byte-windows/fp-{r["component"]}.json']
    w = _build_time_owner(w)
    require(w["id"] == owner and w["target"] == "node115" and "dependency" not in w
            and w["component"] == r["component"] and w["source_kind"] == "first-party clean-room rebuild"
            and w["target_body_sha256"] == digest(target) == r["target_body_sha256"], "owner identity")
    census = f"research/work-items/RE-001-node115-first-party-wave{wave}-consolidation/census.json"
    i, c = hits[census]
    original = (packet / "bodies.bin").read_bytes()
    source = original[r["body_offset"]:r["body_offset"] + n]
    fields = [{"kind": f["type"], "width": f["width"], "offset": f["offset"],
               "addend": f["addend"]} for f in r["relocations"]]
    require(c["source_packet"] == packet.name and c["component"] == r["component"]
            and c["bytes"] == n == r["size"] and c["symbol"] == field(r, "symbol", "compiled_symbol")
            and c["target_body_sha256"] == digest(target) and c["relocations"] == fields
            and c["source_body_sha256"] == digest(source) == r["body_sha256"], "consolidation identity")

    def verify(candidate, path, index, offset, data, remaining):
        src = candidate["source"]
        require(candidate["evidence"] == path and src["path"] == str(Path(path).with_name(
                "bodies.bin" if path == census else "placed.bin")) and src["encoding"] == "binary"
                and src["offset"] == offset and src.get("length", n) == n
                and src["body_sha256"] == digest(data), "source reference")
        require(read(src["path"])[offset:offset + n] == data, "published bytes")
        ref = {"path": path, "pointer": ["records", index, "relocations"]}
        require(candidate.get("relocations") == (ref if remaining else None), "relocation pointer")

    read(census)
    verify(w.get("prior_candidate", w), census, i, c["source_offset"], source, fields)
    active = census
    for path, (j, row) in hits.items():
        if path.endswith("/comparison.json"):
            read(path)
            require(row["id"] == owner and row["target_body_sha256"] == digest(target), "placement owner")
            body, rest = replay(row, source, target, fields)
            offset = field(row, "placed_offset", "source_offset")
            verify(w, path, j, offset, body, rest)
            active = path
    require(active == w["evidence"], "missing active placement")


def check(root, packet, records, image, owners):
    # The registry remains the only coverage authority. Read only evidence linked to each owner.
    pins = json.loads((root / "research/byte-windows.json").read_bytes())["evidence_sha256"]
    text = next(sec for sec in sections(image) if sec["name"] == ".text")
    cache = {}

    def read(path):
        if path not in cache:
            require(path in pins and (root / path).resolve().is_relative_to(root / "research/work-items"),
                    "unpublished evidence")
            data = (root / path).read_bytes()
            require(digest(data) == pins[path], f"stale evidence: {path}")
            cache[path] = data
        return cache[path]

    for r in records:
        w = owners[r["start"]]
        while (not w["evidence"].endswith(("/census.json", "/comparison.json")) or "-relocations-final/" in w["evidence"]) \
                and "prior_candidate" in w:
            # A later full relink or the last relocation fill replaced this packet's window; audit the window it kept.
            require((w["start"], w["end"], w["target_body_sha256"]) == (r["start"], r["end"], r["target_body_sha256"]),
                    "relinked owner")
            w = w["prior_candidate"]
        off = r["start"] - text["address"]
        require(0 <= off <= text["size"] - r["size"], ".text bounds")
        start = text["offset"] + off
        hits = {f'research/byte-windows/fp-{r["component"]}.json': (None, w)}
        for path in {w["evidence"], w.get("prior_candidate", w)["evidence"]}:
            rows = json.loads(read(path))["records"]
            matches = [(i, x) for i, x in enumerate(rows)
                       if (x["start"], x["end"]) == (r["start"], r["end"])]
            require(len(matches) == 1, f"nonunique evidence: {path}")
            hits[path] = matches[0]
        authenticate(packet, r, hits, image[start:start + r["size"]], read)
