# SPDX-License-Identifier: MIT
"""Place node #115 cancellation drops using recorded Rust operands, then compare."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
ASYNC = ITEMS / "RE-012-node115-i3927-pair-a"
TASK = ITEMS / "RE-001-node115-connection-task-drops"
SMALL = ITEMS / "RE-012-node115-small-bodies-03"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pinned(path, expected):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == expected, str(path))
    return data


def place(va, body, fields):
    out = bytearray(body)
    end = 0
    for pos, kind, add, dest in fields:
        require(max(end, 1) <= pos < len(body) - 3 and (kind, add) == (4, -4), "PLT32")
        require(body[pos-1] in (0xe8, 0xe9) and body[pos:pos+4] == bytes(4), "operand")
        pack_into("<i", out, pos, dest + add - (va + pos))
        end = pos + 4
    return bytes(out)


def replay():
    async_doc = json.loads(pinned(ASYNC / "records.json",
        "737ea9805fbd4ef714bb99d03cec574529149c177d3277f746f826ce59e3c7ce"))
    tasks = json.loads(pinned(TASK / "records.json",
        "d6f46246f86a2788aaedbd8dc7e8cf9a6037277152500a6f0780578184b9e19e"))
    small = json.loads(pinned(SMALL / "records.json",
        "ed8e9564e09e76b0135c0c4f11dcff9a534857c8a5e1d87a0fe78b08f1236b00"))
    blob = pinned(SMALL / "bodies.bin", "19d07373b39a836ec6a265e5982337793ec423ac81f8551f2cc52886722704eb")
    require(async_doc["target"] == tasks["target"] == small["target_sha256"] == SHA, "artifact")
    rows = async_doc["rows"]
    require([int(r["start"], 16) for r in rows] == [0x2aac810, 0x2aace80, 0x2aace10, 0x2a9fee0],
            "packet order")
    output = bytearray()
    for r in rows:
        va = int(r["start"], 16)
        body = bytes.fromhex(r["unlinked"])
        peer = tasks["windows"][r["start"]]
        require(peer["source"] == r["unlinked"] and peer["start"] == va and
                peer["end"] == va+len(body) == int(r["end"], 16), "compiler body")
        require(peer["unwind"]["lsda_hex"] == r["lsda_hex"] and
                peer["unwind"]["fde"] == int(r["fde"], 16), "frame")
        require(all(f["kind"] == "R_X86_64_PLT32" for f in r["relocations"]), "async RELAs")
        fields = [(f["offset"], 4, f["addend"], int(f["destination"], 16)) for f in r["relocations"]]
        require(fields == [(p, k, a, dest) for p, k, a, _, dest in peer["fields"]], "task bindings")
        if va == 0x2a9fee0:
            alt = small["models"][1]
            require((alt["address"], alt["end"], alt["source_offset"], alt["bytes"]) ==
                    (r["start"], r["end"], 362, 122), "original window")
            original = [(f["offset"], f["kind"], f["addend"], int(f["target"], 16))
                        for f in alt["fields"]]

            def agrees(raw, refs, table):
                return (raw == body and sha256(raw).hexdigest() == alt["body_sha256"]
                        and refs == fields and table == r["lsda_hex"])

            raw = blob[362:]
            require(agrees(raw, original, alt["lsda"]), "small-body model")
            require(not agrees(raw[:-1], original, alt["lsda"]), "short prior")
            require(not agrees(raw, original[::-1], alt["lsda"]), "reordered prior bindings")
            require(not agrees(raw, original, rows[0]["lsda_hex"]), "short-body landing table")
        # Only the Rust section, relocation records and destinations enter the placement.
        linked = place(va, body, fields)
        require(linked.hex() == r["placed"] == peer["target"], "placement")
        require(sha256(linked).hexdigest() == r["sha256"], "placed digest")
        for i, (p, k, a, dest) in enumerate(fields):
            wrong = fields.copy()
            wrong[i] = (p, k, a, dest+1)
            require(place(va, body, wrong) != linked, "shifted destination")
            require(place(va, body, fields[:i] + fields[i+1:]) != linked, "missing field")
        require(bytes.fromhex(peer["wider"]) != body, "wider layout")
        print(hex(va), len(output), len(body), len(fields), r["sha256"])
        output.extend(linked)
    node = pinned(NODE, SHA)
    for r in rows:
        begin = int(r["start"], 16) - 0x1000
        lsda = int(r["lsda"], 16)
        require(node[begin:begin+r["length"]].hex() == r["placed"] and
                node[lsda:lsda+16].hex() == r["lsda_hex"], "target code or LSDA")
    return bytes(output)


if __name__ == "__main__":
    actual = replay()
    require(actual == (HERE / "placed.bin").read_bytes(), "stored placements")
    print("PASS #115", SHA)
    print("4 bodies, 413 placed bytes, 17 shifted and 17 omitted fields rejected, 3 invalid prior models rejected")
