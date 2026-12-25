#!/usr/bin/env python3
"""Owners of 38 windows that were credited to serialization but hold other code.

Checks, against node 115 itself, the body or data that names each function, and that the registry
carries the corrected owner. The target is read as data and never run.
"""
import collections
import json
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import closure
from closure import ROOT, SHA, check, ownership

CORE = [0x1607c70, 0x1607e10, 0x1607fc0, 0x1608170, 0x1608320, 0x1608340, 0x1608670, 0x16090f0, 0x1609310,
        0x1609330, 0x1609490, 0x1609640, 0x1609850, 0x44e7f00, 0x46dd810, 0x4747720, 0x47733f0, 0x4775f80,
        0x5615be0, 0x581f7f0, 0x5c4d2e8, 0x5ca6ce0]
NAMED = {  # start: (string the function loads, dependency, component)
    0x22f5be0: ("struct TransactionSignedWire", None, "evm"), 0x22f5c20: ("enum TransactionWire", None, "evm"),
    0x44dc0f0: ("enum TransactionWire", None, "evm"), 0x44dc510: ("struct TransactionSignedWire", None, "evm"),
    0x5b09670: ("struct TransactionSignedWire", None, "evm"), 0x5b09810: ("enum TransactionWire", None, "evm"),
    0x29b0550: ("struct LogFlattenDeserializer", "vendored-crates", "serialization"),
    0x29b05d0: ("struct LogUnflattenDeserializer", "vendored-crates", "serialization"),
    0x50d93a0: ("struct LogUnflattenDeserializer", "vendored-crates", "serialization"),
    0x50d9500: ("struct LogFlattenDeserializer", "vendored-crates", "serialization"),
    0x535ea20: ("Round", None, "l1-shared"), 0x535eb60: ("BridgeEpoch", None, "bridge"),
    0x537f6e0: ("FpDecimal", None, "l1-shared"), 0x53d4a10: ("Decibps", None, "l1-shared"),
    0x5913df0: ("Oid", None, "orderbook"), 0x5a0f570: ("TwapId", None, "orderbook")}
ALLOY = ROOT / "src/node115-l1-block-number-precompile/vendor/alloy-primitives-1.7.3/src/log/serde.rs"
DURATION_DEBUG, DURATION_VTABLE_SLOT = 0x16892a0, 0x64031a0


def masked(engine, image, start, end):
    """Body with every 4-byte PC-relative field cleared."""
    place = image.offset(start)
    body = bytearray(image.data[place:place + end - start])
    for ins in engine.disasm(bytes(body), start):
        relative = ins.mnemonic[0] == "j" or ins.mnemonic == "call" or "rip" in ins.op_str
        for offset, size in ((ins.disp_offset, ins.disp_size), (ins.imm_offset, ins.imm_size)):
            if relative and offset and size == 4:
                at = ins.address - start + offset
                body[at:at + 4] = bytes(4)
    return bytes(body)


def loaded(engine, image, start, end):
    """Strings loaded as a (pointer, length) pair by a short function."""
    place, pointers, lengths = image.offset(start), [], []
    for ins in engine.disasm(image.data[place:place + end - start], start):
        match = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
        if ins.mnemonic == "lea" and match:
            pointers.append(ins.address + ins.size + int(match[2], 0) * (1 if match[1] == "+" else -1))
        size = re.fullmatch(r"e?[a-z0-9]+, (0x[0-9a-f]+|[0-9]+)", ins.op_str)
        if ins.mnemonic == "mov" and size:
            lengths.append(int(size[1], 0))
    return {image.data[image.offset(p):image.offset(p) + n].decode("latin1") for p in pointers for n in lengths}


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(closure.hashlib.sha256(data).hexdigest() == SHA, "target digest")
    image, extents = ownership.Image(data), dict(ownership.load_fdes(data))
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    registry = closure.windows()
    by_size = collections.defaultdict(list)
    wanted = {extents[s] - s for s in CORE}
    for s, e in extents.items():
        if e - s in wanted and registry.get(s, {}).get("dependency") == "rust-core" and s not in CORE:
            by_size[e - s].append(s)
    alone = []
    for s in CORE:
        w = registry[s]
        check(w.get("dependency") == "rust-core", "%x is not tagged rust-core" % s)
        shape = masked(engine, image, s, extents[s])
        twins = [t for t in by_size[extents[s] - s] if masked(engine, image, t, extents[t]) == shape]
        if not twins:
            alone.append(s)
        print("%#x %4d B rust-core, %3d other rust-core windows with the same masked body: %s" % (
            s, extents[s] - s, len(twins), w["label"][:90]))
    check(set(alone) <= {0x1608340, 0x1609640}, "functions without a rust-core twin changed")
    print("0x1608340 and 0x1609640 have no twin: [u8; 4] and [u32] Debug, both generic core code over primitive types")
    body = image.offset(0x16090f0)
    slot = 0x16090f0 + 9 + int.from_bytes(data[body + 5:body + 9], "little", signed=True)
    check(image.relative[slot] == DURATION_DEBUG and image.relative[DURATION_VTABLE_SLOT] == 0x16090f0, "Duration edge")
    check("Duration" in registry[DURATION_DEBUG]["label"] and "Duration" in registry[0x16090f0]["label"], "Duration label")
    print("0x16090f0 jumps through %#x to %#x, %s" % (slot, DURATION_DEBUG, registry[DURATION_DEBUG]["label"][:90]))
    crate = ALLOY.read_text()
    for s, (text, dependency, component) in NAMED.items():
        w = registry[s]
        check(text in loaded(engine, image, s, extents[s]), "%x does not load %r" % (s, text))
        check((w.get("dependency"), w["component"]) == (dependency, component), "%x owner" % s)
        if dependency:
            check(re.search(r"\b" + text.split()[1] + r"\b", crate), "type is not in alloy-primitives")
        print("%#x loads %-32r -> %s" % (s, text, dependency or component))
    print("PASS %d core, %d named" % (len(CORE), len(NAMED)))


if __name__ == "__main__":
    main()
