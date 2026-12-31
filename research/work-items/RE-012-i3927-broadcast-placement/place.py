"""Place the #115 broadcast constructor using the RE-002 Rust object and bindings."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.parent / "RE-002-node115-broadcast-channel-new"
spec = importlib.util.spec_from_file_location("channel_object", SOURCE / "verify.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)
START = 0x5964590
HELPERS = {
    0x4E00A30: ("fp-node-runtime", "node115-fp-node-runtime-w14-4e00a30", 438),
    0x594DE60: ("action-dispatch-p02", "node115-i3924-broadcast-recv-594de60", 225),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def helper(node, addr):
    shard, name, size = HELPERS[addr]
    registry = json.loads((ROOT / f"research/byte-windows/{shard}.json").read_bytes())
    row, = [w for w in registry["windows"] if w["id"] == name]
    require((row["target"], row["start"], row["end"]) == ("node115", addr, addr + size),
            "callee coordinates")
    src = row["source"]
    with (ROOT / src["path"]).open("rb") as f:
        f.seek(src["offset"])
        body = f.read(src["length"])
    require(node.extent(addr) == len(body) == size and body == node.read(addr, size),
            "callee body")
    require(original.sha(body) == src["body_sha256"] == row["target_body_sha256"],
            "callee digest")
    return dict(address=hex(addr), window=name, size=size, sha256=original.sha(body))


def resolve(node, field):
    kind = field["kind"]
    if kind == 2:
        # The two diagnostics occur exactly once each in the loadable segments.
        data = bytes.fromhex(field["data"])
        require(data and node.d.count(data) == 1, "ambiguous diagnostic")
        off = node.d.index(data)
        addr, = [va + off - pos for va, size, pos in node.seg
                 if pos <= off and off + len(data) <= pos + size]
        return addr, addr
    symbol = field["symbol"]
    target, = original.bound(original.DOC["cases"][0], symbol)[0]
    addr = int(target, 16)
    if kind == 9:
        slot, = [slot for slot, value in node.rel.items() if value == addr]
        return slot, addr
    require(kind == 4, "unexpected relocation")
    if symbol == "_Unwind_Resume":
        stub = node.read(addr, 6)
        require(stub[:2] == b"\xff\x25", "PLT jump")
        slot = addr + 6 + struct.unpack_from("<i", stub, 2)[0]
        require(node.rel.get(slot) == symbol, "PLT import")
    else:
        require(addr in HELPERS, "unrecognized direct call")
    return addr, addr


def place(body, fields):
    out = bytearray(body)
    end = 0
    for field in fields:
        at = field["offset"]
        require(end <= at and out[at:at+4] == bytes(4), "expected disjoint zero fields")
        end = at + 4
        struct.pack_into("<i", out, at, int(field["address"], 16) - START - end)
    return bytes(out)


def measure(node):
    rec, objects = original.load()
    model, = rec["models"]
    obj, = objects
    raw = obj["body"]
    require(len(raw) == 377 and len(obj["rel"]) == 13, "unexpected object")
    helpers = [helper(node, a) for a in HELPERS]
    fields = []
    for field in obj["rel"]:
        require(field["addend"] == -4, "unexpected addend")
        dest, referent = resolve(node, field)
        fields.append(dict(offset=field["offset"], kind=original.KINDS[field["kind"]],
                           address=hex(dest), target=hex(referent)))
    placed = place(raw, fields)
    # Only after computing the fields, compare to the constructor and its unwind record.
    original.replay(node, rec, objects)
    actual = node.read(START, len(raw))
    require(placed == actual, "constructor mismatch")
    report = dict(target=original.SHA, start=hex(START), length=len(raw),
                  original_sha256=original.sha(raw), placed_sha256=original.sha(placed),
                  raw_before=sum(a == b for a, b in zip(raw, actual)),
                  raw_after=len(placed), helpers=helpers, fields=fields)
    require(report["placed_sha256"] == model["target_body_sha256"], "target digest")
    return placed, report


if __name__ == "__main__":
    placed, report = measure(original.Node())
    for name, data in (("placed.bin", placed), ("comparison.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
    print("RE-012 #3927 Linux x86-64 node #115", original.SHA)
    for row in report["helpers"]:
        print(row["window"], row["size"], row["sha256"])
    print(report["start"], "fields", len(report["fields"]), "raw before", report["raw_before"],
          "raw after", report["raw_after"], report["placed_sha256"])
