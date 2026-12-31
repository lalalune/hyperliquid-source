"""Compare the arm-89 sibling handlers and their order-book continuations as data."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

HANDLERS = (0x514a080, 0x514ac50)
CONTINUATIONS = (0x5569000, 0x5568a80)
DELTA = 0x1330 - 0x7c0
# Known instruction prefixes and positions of the signed disp32 fields.
SPEC = (
    (HANDLERS, 3015,
     {0x16: ("80b9", 0xa71), 0xe4: ("498d97", 0x7c0),
      0x1e9: ("4d3bb7", 0x7d0), 0x1fd: ("490387", 0x7c8)},
     {"e8": "35 219 5a4 6bf 97e b10 bc3",
      "ff15": "f9 25e 303 351 371 506 65b 6a7 6fc 725 7c6 7de 80b aae adc b1b b45 b6a b94 bbb",
      "488d05": "11a", "660fc605": "127", "488d3d": "aa8 abe", "488d0d": "ac5", "4c8d05": "acc"},
     {0x97e: CONTINUATIONS}),
    (CONTINUATIONS, 1397,
     {0x137: ("4d3bae", 0x7d0), 0x144: ("498bae", 0x7c8),
      0x1a3: ("4d3bae", 0x3ad0), 0x1b4: ("4d03ae", 0x3ac8)},
     {"e8": "47 155 1c5 272 2c2 361 49a 4b2 4c7 4e2 4ea 510 527 543 556 563 56b",
      "ff15": "18f 24d 3e7 40d 42f 45d 48b 4a5 4ba 4d2 53b 549 571",
      "488b2d": "e7", "488d3d": "429 43f 46d", "488d0d": "446 474", "4c8d05": "44d 47b"},
     {0x47: (0x5a21510, 0x5a21ed0), 0x272: (0x5919fc0, 0x5919780),
      0x2c2: (0x593a7a0, 0x593b2f0)}),
    ((0x523e710, 0x523d6b0), 4188,
     {0x96: ("488d93", 0x7c0), 0x4c2: ("483b93", 0x7d0), 0x4d2: ("488b9b", 0x7c8),
      0x5b4: ("488d83", 0x7c0), 0xa8d: ("4c3ba8", 0x7d0), 0xa9a: ("4c8bb0", 0x7c8)},
     {"e8": "57 1f2 469 4ea aab ae2 b35 b89 c09 e07 e7d ec1 f88 fc7 fd9 100b 101a 1036 1048 1050",
      "ff15": "a8 168 481 a42 ea2 ee3 ef5 f04 f32 f41 f6f f93 fbf 1003 1022 1056",
      "488d3d": "edd eef efe f14 f3b f51", "488d0d": "f1b f58", "4c8d05": "f22 f5f"},
     {0x57: (0x51a5e50, 0x51a60b0), 0xb35: (0x51a5e50, 0x51a60b0),
      0x1f2: (0x5571e70, 0x5570660)}),
)


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, label):
    if not condition:
        raise ValueError(label)


def frame(image, address):
    row = dict(image.frame(address))
    for key in ("start", "fde", "lsda_va"):
        row.pop(key)
    return row


def compare(image, spec):
    starts, size, layouts, groups, alternatives = spec
    for addr in starts:
        require(image.fdes[addr]["end"] == addr + size, "extent")
    left, right = (image.body(addr, size) for addr in starts)
    require(len(left) == len(right) == size, "truncated")
    covered = set()

    def operand(offset, prefix):
        op = bytes.fromhex(prefix)
        span = set(range(offset, offset+4))
        require(not span.intersection(covered), "overlapping fields")
        covered.update(span)
        for buf in (left, right):
            require(buf[offset-len(op):offset] == op, f"instruction at {offset:#x}")
        return tuple(struct.unpack_from("<i", buf, offset)[0] for buf in (left, right))

    for pos, (prefix, initial) in layouts.items():
        require(operand(pos, prefix) == (initial, initial + DELTA), f"layout at {pos:#x}")
    links = []
    for prefix, fields in groups.items():
        for pos in (int(x, 16) for x in fields.split()):
            values = operand(pos, prefix)
            length = 5 if prefix == "660fc605" else 4
            dest = tuple(a + pos + length + val for a, val in zip(starts, values))
            if pos in alternatives:
                require(dest == alternatives[pos] and all(d in image.fdes for d in dest),
                        f"specialized pair at {pos:#x}")
            else:
                require(dest[0] == dest[1], f"reference at {pos:#x}")
            links.append(dict(offset=pos, prefix=prefix, targets=list(map(hex, dest))))
    diff = {i for i, (x, y) in enumerate(zip(left, right)) if x != y}
    require(not diff - covered, f"unexplained bytes {sorted(diff - covered)}")
    first, second = (frame(image, addr) for addr in starts)
    require(first == second, "unwind")
    return dict(starts=list(map(hex, starts)), length=size, differing_bytes=len(diff),
                same_destinations=len(links)-len(alternatives), paired_calls=len(alternatives),
                frame_sites=len(first["sites"]), body_sha256=[sha256(b).hexdigest() for b in (left, right)],
                layouts=[dict(offset=i, timed=k, recording=k+DELTA) for i, (_, k) in layouts.items()],
                references=sorted(links, key=lambda x: x["offset"]))


def routes(image):
    rows = []
    for label, wrapper, switch, handler in (
        ("central", 0x2c0c31e, 0x2bdcade, 0x285d440),
        ("timed", 0x54f65c0, 0x55fa9f2, HANDLERS[0]),
        ("recording", 0x5545900, 0x55fbac2, HANDLERS[1]),
    ):
        for site in (wrapper, switch):
            call = image.body(site, 5)
            require(call[0] == 0xe8 and site + 5 + struct.unpack_from("<i", call, 1)[0] == handler,
                    "entry route")
        rows.append(dict(layout=label, wrapper_call=hex(wrapper), switch_call=hex(switch),
                         handler=hex(handler)))
    return rows


def calculate(image):
    # Load status, compare against 0x1a2, branch over the tag-6 success result.
    success = bytes.fromhex("0fb74424303da20100007511488b442438c6030648894308")
    for addr in HANDLERS:
        require(image.body(addr + 0x982, len(success)) == success, "result")
    return dict(target_sha256=uc.SHA256, routes=routes(image),
                comparisons=[compare(image, s) for s in SPEC])


# Operand positions belong to each object separately. They are not aligned
# with the target and are never used to mask a difference.
CENTRAL = {0x16: ("80b9", 0xa71), 0x172: ("498d97", 0x7c0),
           0x3c5: ("4d3ba7", 0x7d0), 0x3d9: ("490387", 0x7c8)}
OBJECTS = (
    ("central", 0x285d440, 3267, 3359, CENTRAL,
     [(0x16, "80b9"), (0x17c, "498d96"), (0x431, "493b96"), (0x449, "490386")]),
    *((name, start, 3015, 3097, SPEC[0][2],
       [(0x16, "80b9"), (0xe5, "498d97"), (0x21e, "493b9f"), (0x233, "490387")])
      for name, start in zip(("timed", "recording"), HANDLERS)),
    *((name, start, 4188, 4176, SPEC[2][2],
       [(0x9e, "488d93"), (0x4c2, "483b93"), (0x4cf, "488b9b"),
        (0x5b4, "488d83"), (0xaa0, "4c3ba8"), (0xaad, "488b98")])
      for name, start in zip(("timed", "recording"), SPEC[2][0])),
)


def displacement(blob, pos, op):
    prefix = bytes.fromhex(op)
    require(blob[pos-len(prefix):pos] == prefix, "access opcode")
    return struct.unpack_from("<i", blob, pos)[0]


def objects(image, builds):
    blob, records = bytearray(), []
    for spec, (name, source, fields) in zip(OBJECTS, builds, strict=True):
        layout, start, size, length, sites, positions = spec
        require(name == layout and len(source) == length != size, "object extent")
        require(image.fdes[start]["end"] == start + size, "target extent")
        target = image.body(start, size)
        require(len(target) == size, "target size")
        require(fields == sorted(set(fields)) and
                all(0 <= i <= length - 4 and source[i:i+4] == bytes(4) for i in fields),
                "compiler fields")
        mask = {i + j for i in fields for j in range(4)}
        require(len(mask) == 4 * len(fields), "overlapping compiler fields")
        accesses = []
        for (p, (op, value)), (q, prefix) in zip(sites.items(), positions, strict=True):
            expected = value + (DELTA if name == "recording" else 0)
            require(mask.isdisjoint(range(q, q+4)), "field overlaps access")
            require(displacement(source, q, prefix) == displacement(target, p, op) == expected,
                    "context displacement")
            accesses.append(dict(source=q, target=p, value=expected))
        if name == "recording":
            previous = blob[-length:]
            diffs = {i for i in range(length) if previous[i] != source[i]}
            require(diffs == {pos + i for pos, _ in positions for i in (0, 1)}, "layout delta")
            require(fields == records[-1]["compiler_fields"], "layout fields")
        records.append(dict(start=start, end=start+size, layout=name, source_offset=len(blob),
                            source_length=length, source_sha256=sha256(source).hexdigest(),
                            target_sha256=sha256(target).hexdigest(), compiler_fields=fields,
                            accesses=accesses))
        blob.extend(source)
    return bytes(blob), records


def stored(blob, rows):
    for r in rows:
        start = r["source_offset"]
        yield r["layout"], blob[start:start + r["source_length"]], r["compiler_fields"]


def replay(image, blob, document, builds=None):
    result = calculate(image)
    if builds is None:
        builds = stored(blob, document["objects"])
    generated, result["objects"] = objects(image, builds)
    require(generated == blob and result == document, "record drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    builds = None
    if args.rebuild:
        from build import build, liquidation
        from itertools import chain
        builds = chain(build(uc), liquidation(uc))
    replay(uc.load_target(), (HERE / "objects.bin").read_bytes(),
           json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_225_0304), builds)
    print("Five different-length objects, 24 context displacements checked, no aligned matches.")
