"""Register the compiled bodies of the evm rescue packets over copy and unmatched entries (#3918).

python3 research/work-items/RE-011-node115-evm-rescue-replacements/register.py          check only
python3 research/work-items/RE-011-node115-evm-rescue-replacements/register.py --write  rewrite the registry
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
NODE = ROOT / "artifacts/node/115/hl-node"
INDEX = ROOT / "research/byte-windows.json"
DCOPY = ROOT / "research/byte-windows/exact-copies-differing-callees.json"
ITEMS = "research/work-items/"
FIELD = "rmp_serde Compound::serialize_field instance for the HyperEVM %s wire, key %s (0x%x)"
BASIS = ("Complete #115 .eh_frame FDE and equal-sized rustc 1.95.0 STT_FUNC from the cited packet; "
         "all bytes outside the recorded relocation fields are equal.")
TX = "RE-011-i3918-evm-tx-fields-2339dc0"
HEADER = "RE-011-i3918-evm-header-fields-233a5b0"
FIELDS = {
    0x2339dc0: (TX, "transaction", "to"),
    0x233a080: (TX, "transaction", "blobVersionedHashes"),
    0x233af30: (TX, "transaction", "to"),
    0x233b370: (TX, "transaction", "value (passed by the caller)"),
    0x233bc40: (TX, "transaction", "authorizationList"),
    0x233b840: (HEADER, "header", "receiptsRoot or mixHash (passed by the caller)"),
    0x233b900: (HEADER, "header", "logsBloom"),
    0x233a5b0: (HEADER, "header", "blobGasUsed"),
}
CANDIDATES = {
    "node115-i3929-hse2-1768f50": ("RE-011-node115-evm-signed-prefix-1768f50",
        "alloc drop guard for the converted prefix of the in-place collect of signed wire transactions (0x1768f50)"),
    "node115-i3929-hse2-176ba60": ("RE-011-node115-evm-signed-cleanup-176ba60",
        "alloy-consensus Signed<TxLegacy> drop glue: hash OnceLock and input bytes (0x176ba60)"),
}


def node_reader():
    data = NODE.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(count):
        kind, _, off, va, _, filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * size)
        if kind == 1:
            segs.append((va, off, filesz))

    def read(start, end):
        for va, off, n in segs:
            if va <= start and end <= va + n:
                return data[off + start - va:off + end - va]
        raise KeyError(hex(start))
    return read


def locate(packet, start):
    """Pointer to the record, the record, its compiled body file and offset."""
    doc = json.loads((ROOT / ITEMS / packet / "records.json").read_text(encoding="utf-8"))
    if "records" in doc:
        at = 0
        for i, r in enumerate(doc["records"]):
            if r["start"] == start:
                return ["records", i, "relocations"], r, ITEMS + packet + "/bodies.bin", at
            at += r["end"] - r["start"]
    for name, r in doc.get("windows", dict()).items():
        if r["start"] == start:
            for path in sorted((ROOT / ITEMS / packet).glob("*.bin")):
                if hashlib.sha256(path.read_bytes()).hexdigest() == r["source_sha256"]:
                    return ["windows", name, "relocations"], r, ITEMS + packet + "/" + path.name, 0
    raise KeyError(packet + " " + hex(start))


def entry(read, wid, label, packet, start):
    pointer, r, path, offset = locate(packet, start)
    n = r["end"] - r["start"]
    body = (ROOT / path).read_bytes()[offset:offset + n]
    node = read(r["start"], r["end"])
    want = r.get("source_body_sha256") or r.get("source_sha256")
    if hashlib.sha256(body).hexdigest() != want:
        raise ValueError("source digest " + hex(start))
    if hashlib.sha256(node).hexdigest() != r["target_sha256"]:
        raise ValueError("target digest " + hex(start))
    covered = set()
    for rel in r["relocations"]:
        covered.update(range(rel["offset"], rel["offset"] + rel["width"]))
    bad = [i for i in range(n) if body[i] != node[i] and i not in covered]
    if bad:
        raise ValueError("difference outside relocation fields at " + hex(start))
    return {
        "id": wid, "label": label, "component": "foundation", "target": "node115",
        "start": r["start"], "end": r["end"], "target_body_sha256": r["target_sha256"],
        "source": {"path": path, "encoding": "binary", "offset": offset, "length": n,
                   "body_sha256": hashlib.sha256(body).hexdigest()},
        "source_kind": "clean-room rebuild of a library instance", "boundary_basis": BASIS,
        "evidence": ITEMS + packet + "/records.json",
        "relocations": {"path": ITEMS + packet + "/records.json", "pointer": pointer},
        "dependency": "vendored-crates",
    }


SIBLINGS = ("node115-evm-tx-fields-233a0e0", "node115-evm-tx-fields-233b8a0")
EVM = ROOT / "research/byte-windows/fp-evm.json"
MOVED = ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"


def dump(path, doc, compact):
    text = json.dumps(doc, separators=(",", ":")) if compact else json.dumps(doc, indent=2)
    path.write_text(text + "\n", encoding="utf-8")


def main():
    write = "--write" in sys.argv
    read = node_reader()
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    dcopy = json.loads(DCOPY.read_text(encoding="utf-8"))
    evm = json.loads(EVM.read_text(encoding="utf-8"))
    have = set(w["id"] for w in index["windows"])
    keep, replaced = [], dict()
    for w in dcopy["windows"]:
        if w["start"] in FIELDS and w["id"] == "node115-dcopy-%x" % w["start"]:
            replaced[w["start"]] = w
        else:
            keep.append(w)
    for start, (packet, kind, key) in sorted(FIELDS.items()):
        wid = "node115-evm-rescue-field-%x" % start
        new = entry(read, wid, FIELD % (kind, key, start), packet, start)
        if start in replaced:
            old = replaced[start]
            new["prior_candidate"] = dict(id=old["id"], component=old["component"],
                                          dependency=old.get("dependency", ""), label=old["label"])
            index["windows"].append(new)
            print("replace", old["id"], old["component"], old.get("dependency", "-"), "->", wid, new["end"] - new["start"])
        elif wid in have:
            print("already registered", wid)
        else:
            raise ValueError("neither copy nor replacement for " + hex(start))
    for w in index["windows"]:
        if w["id"] in CANDIDATES:
            packet, label = CANDIDATES[w["id"]]
            fresh = entry(read, w["id"], label, packet, w["start"])
            if w["evidence"] == fresh["evidence"]:
                print("already matched", w["id"])
                continue
            fresh["component"], fresh["dependency"] = w["component"], w["dependency"]
            fresh["prior_candidate"] = dict(label=w["label"], evidence=w["evidence"], source=w["source"])
            w.clear()
            w.update(fresh)
            print("matched", w["id"], "by", packet, w["end"] - w["start"])
    rows = []
    for w in evm["windows"]:
        if w["id"] in SIBLINGS and w["component"] == "evm":
            rows.append("\t".join([hex(w["start"]), w["id"], "evm", "", "foundation", "vendored-crates", w["label"]]))
            w["component"], w["dependency"] = "foundation", "vendored-crates"
            print("move", w["id"], "evm -> foundation vendored-crates")
    pins = index["evidence_sha256"]
    for w in index["windows"]:
        if w["id"] in CANDIDATES or w["id"].startswith("node115-evm-rescue-field-"):
            for path in (w["evidence"], w["source"]["path"]):
                digest = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
                if pins.get(path) != digest:
                    print("pin", path)
                    pins[path] = digest
    if write:
        dcopy["windows"] = keep
        dump(DCOPY, dcopy, True)
        dump(INDEX, index, True)
        dump(EVM, evm, False)
        if rows:
            with MOVED.open("a") as fh:
                fh.write("\n".join(rows) + "\n")
        print("written")


if __name__ == "__main__":
    main()
