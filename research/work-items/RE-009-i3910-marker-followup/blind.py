"""Position experiment with four absent callers and no target Location or path records."""
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, str(Path("tools").resolve()))
from unwind_compare_115 import Image, require  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXCLUDE = {0x1692CA0: 841, 0x1692FF0: 560, 0x1696B10: 128, 0x1698C00: 264}
WRITER, RENDER, DEBUG = 0x1505A50, 0x1696B90, 0x1457040
NAMES = {"checkpoint_shard": 0x1692CA0, "write_marker": 0x1696B10}


def project(data):
    """Only masked .text, FDE extents and code-pointer relocation pairs survive."""
    image = Image(data)
    lo = image.secs[".text"]["address"]
    text = bytearray(image.body(lo, image.secs[".text"]["size"]))
    extents = {pc: fde["end"] for pc, fde in image.fdes.items()}
    for pc, size in EXCLUDE.items():
        require(extents[pc] == pc + size, "different caller size")
        text[pc - lo:pc + size - lo] = b"\xcc" * size
    rel = image.secs[".rela.dyn"]
    relocs = struct.iter_unpack("<QQq", data[rel["offset"]:rel["offset"] + rel["size"]])
    entries = {slot: addr for slot, kind, addr in relocs if kind == 8 and addr in extents}
    writers = sorted(slot for slot, addr in entries.items() if addr == WRITER)
    pairs = {slot: addr for slot, addr in entries.items() if entries.get(slot + 24) == DEBUG}
    return bytes(text), lo, extents, writers, pairs


def writer_sites(text, lo, extents, slot):
    """Decode each exterior FF 15 writer call from its FDE start, keeping all alternatives."""
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    starts = sorted(extents)
    cursor, calls = 0, []
    while True:
        field = text.find(b"\xff\x15", cursor)
        if field < 0:
            break
        cursor = field + 1
        pc = lo + field
        if pc + 6 + struct.unpack_from("<i", text, field + 2)[0] != slot:
            continue
        start = starts[bisect_right(starts, pc) - 1]
        end = extents[start]
        require(start <= pc < end and start not in EXCLUDE, "off-FDE call")
        ins = list(decoder.disasm_lite(text[start - lo:end - lo], start))
        idx, = [i for i, (a, n, op, _) in enumerate(ins) if a == pc and n == 6 and op == "call"]
        seq = ins[idx - 3:idx]
        lea, = [a for a, n, op, args in seq if op == "lea" and args.startswith("rdx, [rip") and n == 7]
        require(all(op == "mov" and args.split(",")[0] in ("rdi", "rsi")
                    for a, _, op, args in seq if a > lea), "unknown third argument")
        dst = lea + 7 + struct.unpack_from("<i", text, lea - lo + 3)[0]
        renderer = ins[idx - 5][2:] == ("call", hex(RENDER))
        drop = text[field + 6:field + 19] == bytes.fromhex("4885c07408488b084889c7ff11")
        begin = ins[idx - 5][0]
        calls.append(dict(fde=hex(start), begin=hex(begin), lea=hex(lea), call=hex(pc),
                          bytes=text[begin - lo:field + 19].hex(), third=hex(dst),
                          renderer=renderer, drops_error=drop))
    return calls


def choices(projection, source):
    text, lo, extents, slots, pairs = projection
    slot, = slots
    require(all(text[start - lo:start - lo + n] == b"\xcc" * n for start, n in EXCLUDE.items()),
            "exposed caller")
    calls = writer_sites(text, lo, extents, slot)
    drops = [s for s in calls if s["drops_error"]]
    others = [s for s in calls if not s["drops_error"]]
    marker, = {s["third"] for s in drops}
    require(len(calls) == 9 and len(drops) == 5 and sum(s["renderer"] for s in drops) == 3
            and all(s["third"] != marker for s in others), "ambiguous marker family")

    # Conditional linker-order hypothesis. Use only code-pointer pairs,
    # not the target data records preceding the chosen table.
    end = 0x1692FF0 + EXCLUDE[0x1692FF0]
    require(extents[end] == end + 8 and text[end - lo:end - lo + 8] == bytes.fromhex("488b3f488b07ff20"),
            "different drop thunk")
    table, = [pc for pc, drop in pairs.items() if drop == end]
    require(len(pairs) == 22, "different Debug candidates")
    hub, markers = [], []
    for name, caller in source["callers"].items():
        start = NAMES[name]
        require(caller["size"] == EXCLUDE[start], "caller size")
        for field in caller["fields"]:
            path = field["location"][0]
            key = f"{start:#x}+{field['offset']:#x}"
            lea = bytes.fromhex(field["lea"])
            require(lea[:3] in (b"\x48\x8d\x15", b"\x48\x8d\x3d", b"\x4c\x8d\x05"), "LEA")
            value = int(caller["address"], 16) + field["offset"] + 4 + struct.unpack("<i", lea[3:])[0]
            require(value == int(field["address"], 16), "compiled Location target")
            if path == "base/src/fu.rs":
                markers.append((value, key))
            else:
                require(path == "db/src/db_hub.rs" and name == "checkpoint_shard", "hub source")
                hub.append((value, key))
    hub.sort()
    require(len(markers) == 2 and markers[0][0] == markers[1][0], "separate marker records")
    require(len(hub) == 3 and [v - hub[0][0] for v, _ in hub] == [0, 24, 48], "hub record order")
    predicted = {key: marker for _, key in markers}
    predicted.update({key: hex(table - (3 - idx) * 24) for idx, (_, key) in enumerate(hub)})
    return dict(masked_text_sha256=sha256(text).hexdigest(), writer_slot=hex(slot), calls=calls,
                debug_pairs={hex(k): hex(v) for k, v in sorted(pairs.items())},
                debug_anchor=hex(table), predictions=predicted)


if __name__ == "__main__":
    data = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == SHA, "wrong #115 ELF")
    print(json.dumps(choices(project(data), json.loads(Path(sys.argv[1]).read_text())), indent=2))
