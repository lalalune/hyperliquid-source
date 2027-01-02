"""RE-001 #3906. Bind the six read_value fields from a separate rate-limit caller."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
OLD = HERE.with_name("RE-001-node115-foundation-file-value")
prev = runpy.run_path(str(OLD / "verify.py"))
read, require, sha = (prev[k] for k in ("read", "require", "sha"))
START = 0x565c340
PEER = 0x59db573
ERROR_HASH = "f2c2f52b9e9d3677485c2706f20630d828cef2b48458d90d08198f99fb128c90"
LIMITED_HASH = "1dc2923bdbbebe6807ef324d24665ffd55d3dc6c66e37397e25e33639e04447b"
# Instructions in the rate-limit path, in the order of the compiler operands.
USES = (
    (0x59db5a4, b"\x48\x8d\x05", "borrowed error"),
    (0x59db5b0, b"\x48\x8d\x05", "load message"),
    (0x59db5d0, b"\x48\x8d\x05", "limited display"),
    (0x59db5dc, b"\x48\x8d\x35", "outer template"),
    (0x59db5e3, b"\x48\x8d\x0d", "caller location"),
    (0x59db5f2, b"\xff\x15", "report slot"),
)


def bindings(image):
    require(image.fde(PEER) == (0x59db3a0, 0x59db6f4), "peer FDE")
    require(read(image, PEER, 7) == bytes.fromhex("49837e6000747e") and
            read(image, 0x59db5fb, 4) == bytes.fromhex("49f76640"), "peer error and value")
    result = []
    for pc, opcode, role in USES:
        require(read(image, pc, len(opcode)) == opcode, "peer instruction")
        field = pc + len(opcode)
        dest = field + 4 + struct.unpack("<i", read(image, field, 4))[0]
        result.append(dict(peer=hex(pc), role=role, destination=dest))
    error, message, limited, outer, loc, slot = [row["destination"] for row in result]
    template = b"\x28Last load of FileModTimeTracker failed: \xc0\0"
    require(read(image, message, len(template)) == template, "message")
    require(outer == 0x43b857 and read(image, outer, 2) == b"\xc0\0", "format")
    links = image.relative()
    require(loc in links and image.location(loc, links) == ("base/src/file_mod_time_tracker.rs", 62, 13),
            "report location")
    require(links.get(slot) == 0x150b310, "report binding")
    # Both callback extents and their nested references reproduce in the parent replay.
    for va, size, digest in [(error, 11, ERROR_HASH), (limited, 120, LIMITED_HASH)]:
        require(sha(read(image, va, size)) == digest and image.exact_fde(va) == (va, va+size),
                "formatter")
    return result


def place(image, source, fields):
    require(len(source) == 174, "source extent")
    body = bytearray(source)
    entries = bindings(image)
    for field, row in zip(fields, entries, strict=True):
        off = field["offset"]
        require(field["kind"] == (9 if row["role"] == "report slot" else 2)
                and field["addend"] == -4, "relocation")
        require(0 <= off <= len(body)-4 and body[off:off+4] == bytes(4), "placeholder")
        delta = row["destination"] + field["addend"] - (START + off)
        require(-2**31 <= delta < 2**31, "displacement range")
        struct.pack_into("<i", body, off, delta)
        row.update(field, displacement=delta)
    return bytes(body), entries


def verify(image):
    raw = bytes.fromhex((OLD / "rebuilt.hex").read_text())[:174]
    fields = json.loads((OLD / "records.json").read_bytes())["records"][0]["relocations"]
    body, entries = place(image, raw, fields)
    require(image.exact_fde(START) == (START, START+len(body)), "selector FDE")
    target = read(image, START, len(body))
    require(body == target, "placed selector")
    return body, dict(sha256=prev["v"]["shared"]["SHA256"], compiler=prev["v"]["RUST"],
                      start=START, end=START+len(body), bindings=entries,
                      unplaced_sha256=sha(raw), placed_sha256=sha(body), target_sha256=sha(target),
                      raw_equal_bytes=len(body), relocations=[])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    code, report = verify(prev["v"]["load_image"]())
    for name, result in (("records.json", json.dumps(report, indent=2)), ("placed.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(result + "\n")
        require((HERE / name).read_text() == result + "\n", name)
    print(report["sha256"], hex(START), "174/174 raw equal, six references from", hex(PEER))
