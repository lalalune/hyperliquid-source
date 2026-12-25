"""Read unplaced object excerpts from Storage compiler packets. Never use placed code as an input."""
from functools import lru_cache
import json
import struct

from scope import WI, require, sha

READ = {}


@lru_cache(maxsize=None)
def read(path):
    raw = path.read_bytes()
    READ[str(path.relative_to(WI))] = sha(raw)
    return raw


@lru_cache(maxsize=None)
def document(source):
    packet, filename = source.split("/")
    return json.loads(read(WI / packet / (filename + ".json")))


def fields(row):
    result = []
    for f in row.get("fields", row.get("relas", row.get("relocations", []))):
        if isinstance(f, dict):
            result.append([f["offset"], f.get("kind", f.get("type")), f["addend"]])
        elif isinstance(f[1], str):
            result.append([f[0], f[2], f[3]])
        else:
            result.append(f[:3])
    return sorted(result)


def etrel(row, fde=None, cie=None, section=None):
    blob = bytes.fromhex(fde or row["fde"])
    common = cie or row["cie"]
    table = (row.get("lsda") or "") if section is None else section
    require(len(blob) == 4 + struct.unpack_from("<I", blob)[0], "compiler FDE length")
    require(blob[8:12] == bytes(4), "compiler FDE PC")
    return dict(size=struct.unpack_from("<I", blob, 12)[0], cie=common, cfa=blob[16:].hex(),
                personality="rust_eh_personality" if table else None, section=table)


def exported(frame):
    return dict(size=frame["range"], cie=frame["cie"], cfa=frame["cfa"],
                personality=frame["personality"], section=frame["lsda"] or "")


def closure(row):
    """Earlier closure reports retain the zeroed text hash and actual field widths."""
    require(row["body_sha256"] == row["masked_sha256"], "unplaced digest")
    require(all(w == 4 for _, w in row["fields"]), "field width")
    nth, total = map(int, row["fde_position"].split("/"))
    require(1 <= nth <= total, "compiler FDE index")
    return dict(last=nth == total, symbol=row["symbol"], size=row["bytes"], cie=row["cie"], cfa=row["cfa"],
                personality=row["personality"], section=row["lsda"] or "",
                offsets=[i for i, _ in row["fields"]], sha256=row["body_sha256"])


JOURNAL = {"seq": ("account-visitor", 0x1817), "field": ("account-visitor", 0x1731),
           "code_line": ("journal-frames", 1156), "slot_line": ("journal-frames", 0),
           "account_line": ("account-journal", 0), "encode": ("contract-encoder", 0),
           "decode": ("contract-decoder", 0)}


def previous(name, path, r):
    symbol = r.get("symbol", name)
    if "fde_position" in r:
        return closure(r)
    if name == "journal-placement":
        fr = etrel(r)
        unit, offset = JOURNAL[path]
        raw = read(WI / ("RE-009-i3910-" + unit) / "bodies.bin")[offset:offset + fr["size"]]
        require(sha(raw) == r["sha256"], "journal text")
        return dict(symbol=r["function"], body=raw.hex(), fields=fields(r), **fr)
    if name == "archive-decoders":
        data = r["sections"][r["symbol"]]
        return dict(symbol=symbol, sha256=data["sha256"], fields=fields({"fields": data["refs"]}), **etrel(r))
    if name in ("slot-release", "checkpoint-paths"):
        u = r.get("unwind", r)
        fr = etrel(r, u["source_fde"], u.get("source_cie", u.get("cie_hex")), u.get("lsda_hex", ""))
        return dict(symbol=symbol, body=r["unplaced"], fields=fields(r), **fr)
    if name in ("archive-cleanup", "account-batch"):
        # Both original exports save the program starting at byte 21,
        # after the augmentation length and unrelocated four-byte LSDA pointer.
        if name == "account-batch":
            frame = r["unwind"]
            body, rel = r["object_hex"], fields({"fields": r["bindings"]})
            cie, program, table = frame["cie"], frame["cfi"], frame["lsda"]
        else:
            body, rel = r["unplaced"], fields(r)
            cie, program, table = r["cie_unplaced"], r["cfi"], r["lsda_hex"]
        require(cie[18:28] == "7a504c5200" and len(table) > 0, "missing zPLR augmentation")
        return dict(symbol=symbol, body=body, fields=rel, size=len(body) // 2, cie=cie,
                    cfa="0400000000" + program, personality="rust_eh_personality", section=table)
    if name == "other-drops":
        raw = document("RE-009-i3910-other-drops/fresh")[int(path)]
        require(raw["section"] == r["section"], "other-drops section")
        return dict(symbol=symbol, body=raw["text"], fields=fields(raw), **exported(r["frame"]))
    if name == "dep-twin-callee":
        return dict(symbol=symbol, body=r["raw"], fields=fields(r), **exported(r["frame"]))
    if name == "drop-twins":
        return dict(symbol=symbol, body=r["raw"], fields=fields(r), **exported(dict(r, range=len(r["raw"]) // 2)))
    if name in ("rayon-link", "props-link"):
        fr = exported(r.get("frame", r.get("unwind")))
        fr["section"] = r.get("lsda_section", r.get("table"))
        return dict(symbol=symbol, body=r.get("raw", r.get("text")), fields=fields(r), **fr)
    if name == "entry8":
        m = r["metadata"]
        fr = etrel(r, m["fde_object"], m["cie_object"], m["lsda_hex"])
        return dict(symbol=r["object_symbol"], sha256=r["object_sha256"],
                    fields=fields(r), **fr)
    if name == "node115-i3910-step2-a":
        obj = {k: r["unwind"][k]["source"] for k in ("cie", "fde", "lsda")}
        return dict(symbol=symbol, body=r["raw"], fields=fields(r), **etrel(obj))
    return dict(symbol=symbol, body=r.get("raw", r.get("body", r.get("text"))), fields=fields(r), **etrel(r))


def retrieve(locator):
    owner, filename, *parts = locator.split("/")
    row = document(owner + "/" + filename)
    for key in parts:
        row = row[int(key)] if isinstance(row, list) else row[key]
    return previous(owner.removeprefix("RE-009-").removeprefix("i3910-"), "/".join(parts), row)


def unplaced(source, row, rejected):
    """An exact text digest in an earlier frame can bind a separate raw compiler export."""
    if source == "-":
        return row
    require("body" not in row and "sha256" in row, "duplicate compiler text")
    if source.startswith("rejected/"):
        _, recipe, va, result = source.split("/")
        r = rejected[va, recipe, result]
        require(r["size"] == row["size"] and [f[0] for f in r["fields"]] == row["offsets"],
                "alternative object offsets")
        raw = bytes.fromhex(r["body"])
    elif "@" in source:
        path, at = source.split("@")
        data = read(WI / path)
        if path.endswith(".hex"):
            data = bytes.fromhex(data.decode())
        raw = data[int(at):int(at) + row["size"]]
    else:
        filename, keys = source.split(".json/")
        obj = document(filename)
        for key in keys.split("/"):
            obj = obj[int(key)] if isinstance(obj, list) else obj[key]
        raw = bytes.fromhex(obj)
    require(sha(raw) == row["sha256"], "different compiler text")
    return dict(row, body=raw.hex())
