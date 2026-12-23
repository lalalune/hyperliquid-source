"""Unregistered ErrorVTable methods, node #115, ELF virtual addresses."""
import struct

import capstone

START = 0x640A4A0
DROP, BACKTRACE = 0x16BF930, 0x16D4500


def require(ok, why):
    if not ok:
        raise ValueError(why)


def rip(body, va, offset):
    return va + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def identify(image, frames, slots, read):
    def code(v):
        return read(image, v, frames[v])

    def payload(v, length):
        pos = image.offset(v)
        return image.data[pos:pos + length]

    def trait(v):
        require(image.within(v, ".data.rel.ro"), "non-vtable destination")
        size, align = struct.unpack("<QQ", payload(v + 8, 16))
        return {"va": hex(v), "size": size, "align": align,
                "drop": hex(slots.get(v, 0)), "debug": hex(slots[v + 24])}

    addresses = range(START, START + 5 * 48, 48)
    require(sorted(s for s, a in slots.items() if a == DROP) == [0x640A500], "drop slot")
    require(sorted(s for s, a in slots.items() if a == BACKTRACE) ==
            [v + 40 for v in addresses], "backtrace slots")
    require(code(BACKTRACE) == bytes.fromhex("31c0c3"), "expected zero result")
    tables = []
    for base in addresses:
        entries = [slots[base + n * 8] for n in range(6)]
        require(all(v in frames for v in entries), "slot does not point to FDE")
        _, borrowed, boxed, downcast, _, _ = entries
        ref, box, test = (code(v) for v in (borrowed, boxed, downcast))
        require(len(ref) == 12 and ref[:7].hex() == "488d4738488d15" and ref[-1] == 0xc3,
                "borrowed payload must be at +56")
        require(len(box) == 11 and box[:6].hex() == "4889f8488d15" and box[-1] == 0xc3,
                "boxed object keeps base")
        require(len(test) == 33 and test[:8].hex() == "f30f6f06660f7405"
                and test[12:].hex() == "660fd7c8488d573831c081f9ffff0000480f44c2c3",
                "TypeId check must return the same payload or null")
        constant = rip(test, downcast, 8)
        require(image.within(constant, ".rodata"), "TypeId location")
        tables.append({"table": hex(base), "slots": [hex(x) for x in entries],
                       "type_id_va": hex(constant), "type_id": payload(constant, 16).hex(),
                       "object_ref": trait(rip(ref, borrowed, 7)),
                       "object_boxed": trait(rip(box, boxed, 6))})
    require(tables[0]["type_id"] == "2e6aeecefc4513bb1dec1078a58555b5"
            and tables[1]["type_id"] == "6d5dcbd62c50eb637841a657711b8bb9", "known TypeId anchors")
    focused = tables[2]
    require(focused["object_ref"]["size"] == focused["object_ref"]["align"] == 8
            and focused["object_boxed"]["size"] == 64 and focused["object_boxed"]["align"] == 8,
            "wrong error sizes")
    debug = int(focused["object_ref"]["debug"], 16)
    fmt = code(debug)
    require(fmt[31:34].hex() == "488d35" and fmt[38:43].hex() == "ba0c000000", "debug string pair")
    text_va = rip(fmt, debug, 34)
    require(payload(text_va, 12) == b"hyper::Error", "different error")
    drop = code(DROP)
    require(len(drop) == 248 and drop[12:16].hex() == "837f0802" and
            drop[27:31].hex() == "4c8b7338" and drop[55:57].hex() == "ffd0" and
            drop[106:111].hex() == "be18000000" and drop[119:124].hex() == "be40000000",
            "payload destructor, inner and outer sizes")
    require(rip(drop, DROP, 95) == rip(drop, DROP, 102) == 0x64df4a0, "allocator slot")
    require(slots[0x64df4a0] == 0x635de30, "allocator referent")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    listing = {}
    for v in [DROP, BACKTRACE, *[int(x, 16) for x in focused["slots"][1:5]]]:
        instructions = list(md.disasm(code(v), v))
        require(instructions[-1].address + instructions[-1].size == frames[v], "short decode")
        listing[hex(v)] = [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in instructions]
    return {"tables": tables, "debug_pair_va": hex(debug + 31), "literal_va": hex(text_va),
            "literal": "hyper::Error", "listing": listing}


def review(image, frames, unknown, read):
    require({DROP, BACKTRACE} <= unknown, "unexpected prior owners")
    result = identify(image, frames, image.relative, read)

    def reject(slots, read_bytes):
        try:
            identify(image, frames, slots, read_bytes)
        except ValueError:
            return
        raise ValueError("indirect control accepted")

    # Keep a valid FDE in each replaced slot to check more than address membership.
    for index, replacement in [(0, 0x16bf8e0), (1, 0x16d44d0), (5, 0x16d4540)]:
        reject(image.relative | {0x640a500 + 8 * index: replacement}, read)

    for va, offset in [(BACKTRACE, 1), (DROP, 28), (DROP, 120), (0x16D45C0, 19)]:
        def modified(im, a, b):
            buf = bytearray(read(im, a, b))
            if a == va:
                buf[offset] ^= 1
            return buf
        reject(image.relative, modified)
    result["controls_rejected"] = 7
    return result
