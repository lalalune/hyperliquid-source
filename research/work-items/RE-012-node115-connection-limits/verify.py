"""Authenticate both peer admission callers and the separate ABCI stream counter."""
import argparse
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

CALLBACK = 0x2a92c20
ADMISSION = 0x5a628d0
EDGES = [
    (0x2acd967, "ff15", 0x64e7318), (0x2ad1880, "ff15", 0x64e7318),
    (0x2acd96f, "0f85", 0x2acdba8), (0x2ad1888, "0f85", 0x2ad1ac9),
    (0x2acdbef, "488d0d", 0x606f30), (0x2acdbfa, "488d15", 0x644b090),
    (0x2ad1b10, "488d0d", 0x606f30), (0x2ad1b1b, "488d15", 0x644b090),
    (0x5a629d5, "e8", 0x4f207d0), (0x5a62a22, "e8", 0x4f2b1b0),
    (0x5a62a76, "e8", 0x4f1fe90), (0x5a62990, "488d05", 0x93abdb),
    (0x5a629da, "488d05", 0x93ac00), (0x5a62a7b, "488d05", 0x93ac2e),
    (0x5a62bce, "488d05", 0x439f68), (0x5a62bff, "488d0d", 0x64b8630),
    (0x5a62cd8, "e8", 0x4fabf60), (0x5a62e76, "0f85", 0x5a62fe4),
    (0x5a62fb8, "e8", 0x5617370), (0x5a62fcf, "e8", 0x59db3a0),
    (0x2ad5ad2, "ff15", 0x64e7360), (0x2ad66b2, "ff15", 0x64e7360),
    (0x2ad5ad8, "488d05", CALLBACK), (0x2ad66b8, "488d05", CALLBACK),
    (0x4fac167, "0f84", 0x4fac090),
]
SAMPLES = {
    0x2acd96d: "3c03", 0x2ad1886: "3c03", 0x2acdbaf: "3c02", 0x2ad1ad0: "3c02",
    0x5a62a2f: "807b1802", 0x5a62ac6: "b001", 0x5a62b6f: "41803e00",
    0x5a62b7d: "4883f809b908000000480f43c84883f964ba64000000480f42d1",
    0x5a62c23: "48c744247008000000", 0x5a62cd1: "4883c6284889df",
    0x5a62cdd: "483b442470732cb003", 0x5a62e40: "b003", 0x5a62e49: "31c0",
    0x5a62e6a: "3c030f95c14080f5014008cd", 0x5a62fc2: "ba01000000b901000000",
    0x5a62fe2: "3403", 0x4fac193: "49ffc6", 0x4fac19d: "4c0f44f0", 0x4fac2be: "4c89f0",
    0x4784424: "4869c8e803000048b8002cb1570700000031d248f7f1",
    0x478446d: "49898e58010000", 0x59db629: "4d397df07678",
}
for delta in (0, 0xbe0):
    for va, code in [(0x2ad5a89, "48b9616263695f737472"), (0x2ad5a96, "c740077265616d"),
                     (0x2ad5acd, "be58020000"), (0x2ad5adf, "48898424e8340000"),
                     (0x2ad5c67, "4c89a368010000")]:
        SAMPLES[va + delta] = code

LITERALS = {
    0x93abdb: b"maybe_reject_peer_reason_maybe_update",
    0x93ac00: b"maybe_reject_peer_reason_is_firewall_validator",
    0x93ac2e: b"maybe_reject_peer_reason_is_sentry",
    0x439f68: b"\x1an_gossip_peers clipped to \xc0\x00",
}


def read(im, va, n):
    off = im.offset(va)
    return im.blob[off:off+n]


def target(im):
    fdes, operands = [], []
    helpers = [ADMISSION, CALLBACK, 0x4784130, 0x59db3a0, 0x4fabf60, 0x5617370, 0x5656a20]
    starts = set(helpers) | {im.fde(pc)[0] for pc in list(SAMPLES) + [a for a, _, _ in EDGES]}
    for start in sorted(starts):
        _, end = im.exact_fde(start)
        fdes.append(dict(start=hex(start), end=hex(end), file_offset=im.offset(start),
                         sha256=digest(read(im, start, end-start))))
    for pc, prefix, dst in EDGES:
        op = bytes.fromhex(prefix)
        code = read(im, pc, len(op)+4)
        require(code.startswith(op) and pc + len(code) + struct.unpack("<i", code[-4:])[0] == dst,
                f"bad branch or data operand {pc:#x}")
        operands.append(dict(site=hex(pc), raw=code.hex(), destination=hex(dst)))
    for pc, code in SAMPLES.items():
        require(read(im, pc, len(code)//2).hex() == code, f"operand at {pc:#x}")
    for va, text in LITERALS.items():
        require(read(im, va, len(text)) == text, f"literal at {va:#x}")
    slots = im.relative()
    require(slots[0x64e7318] == ADMISSION and slots[0x64e7360] == 0x4784130, "admission or guard slot")
    location = im.location(0x64b8630, slots)
    require(tuple(location) == ("node/src/connections.rs", 500, 13), "clipping location")
    names = ["max peers reached", "not validator or sentry", "abci state request rate limited"]
    reasons = []
    for index, n in enumerate(struct.unpack("<3Q", read(im, 0x606f30, 24))):
        va = slots[0x644b090 + index*8]
        word = read(im, va, n).decode()
        require(word == names[index] and read(im, 0x93ac73 + sum(map(len, names[:index])), n) == word.encode(),
                "reason table")
        reasons.append(dict(tag=index, address=hex(va), text=word, length=n))
    # Resolve the two conditional selects from their operands, including the
    # unsigned comparison above signed i64::MAX and the omitted-file arm.
    bound = lambda pc: int.from_bytes(read(im, pc+1, 4), "little")
    lo, hi = bound(0x5a62b81), bound(0x5a62b8e)
    choices = {}
    for value in [0, 1, 7, 8, 9, 99, 100, 101, 1 << 63, (1 << 64)-1]:
        count = value if value >= read(im, 0x5a62b80, 1)[0] else lo
        count = count if count < read(im, 0x5a62b8d, 1)[0] else hi
        require(count == min(max(value, 8), 100), "unsigned clip")
        choices[str(value)] = count
    probes = [(0x2acd94c, 0x2acd975), (0x2ad1865, 0x2ad188e), (0x2ad5a89, 0x2ad5b06),
              (0x2ad6669, 0x2ad66e6), (0x5a62b6f, 0x5a62ba1), (0x5a62cd1, 0x5a62ce6),
              (0x5a62daf, 0x5a62e50), (0x4fac0e8, 0x4fac1b5), (0x5a62e6a, 0x5a62ea1),
              (0x5a62f54, 0x5a62fe4), (0x59db3ba, 0x59db3df)]
    return dict(fdes=fdes, operands=operands, reasons=reasons, location=location, limits=choices,
                instructions={hex(pc): code for pc, code in sorted(SAMPLES.items())},
                samples={hex(a): read(im, a, b-a).hex() for a, b in probes})


def compiled(path):
    """Return the callback body, the pinned facts about it and unpinned reconstruction sizes.

    The constructor operand, constructor size and admission size belong to the
    evolving reconstruction, not to #115: unrelated edits moved them from
    148/220/1,855 to 238/330/1,775 while the 52-byte callback stayed equal.
    They are printed, and both builds must agree on them, but records.json
    pins only the callback body and the relocation that selects it.
    """
    obj = path.read_bytes()
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"]+s["size"]] for s in secs}
    ctor, = [s for s in data if s.startswith(".text.") and "ConnectionRegistry3new17h" in s]
    found = []
    for off, info, add in struct.iter_unpack("<QQq", data[".rela" + ctor]):
        sec = struct.unpack_from("<H", data[".symtab"], 24 * (info >> 32) + 6)[0]
        name = secs[sec]["name"].removeprefix(".text.")
        if "FnOnce9call_once" in name:
            require((info & 0xffffffff, add) == (2, -4) and data[ctor][off-3:off] == b"\x48\x8d\x05",
                    "private IP predicate reference")
            found.append((off, name))
    (off, name), = found
    require(b"\xc0\x27\x09\0" in data[ctor][off+4:], "600000 ms window")
    funcs = {s: (b, r) for names, b, r in object_functions(obj) for s in names}
    body, rels = funcs[name]
    require(not rels, "unexpected relocation in predicate")
    caller, = [k for k in funcs if "ConnectionRegistry24maybe_reject_peer_reason" in k]
    pinned = dict(callback_name=name.split("17h")[0], callback_raw_sha256=digest(body),
                  ctor_reference=dict(instruction="488d05", kind=2, addend=-4), window_ms=600000)
    observed = dict(ctor_operand=off, ctor_size=len(data[ctor]), check_size=len(funcs[caller][0]))
    return body, pinned, observed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    im = load_image()
    proof = target(im)
    _, end = im.exact_fde(CALLBACK)
    raw = read(im, CALLBACK, end - CALLBACK)
    require(not args.objects[0].samefile(args.objects[1]), "need two builds")
    one, two = map(compiled, args.objects)
    require(one == two, "compilations disagree")
    body, compiler, observed = one
    result = compare(body, raw, [])
    require(result["raw_equal"] and len(body) == 52, "raw callback mismatch")
    for pos in range(len(body)):
        mutant = bytearray(body)
        mutant[pos] ^= 1
        require(not compare(mutant, raw, [])["raw_equal"], "callback control")
    record = dict(start=CALLBACK, end=end, source_body_sha256=digest(body), target_body_sha256=digest(raw),
                  target_hex=raw.hex(), source_offset=0, relocations=[], comparison=result)
    evidence = dict(target_sha256=SHA256, records=[record], compiler=compiler, **proof)
    for filename, content in [("records.json", json.dumps(evidence, indent=2)+"\n"),
                              ("rebuilt.hex", body.hex()+"\n")]:
        path = HERE / filename
        if args.write:
            path.write_text(content)
        require(path.read_text() == content, "stale " + filename)
    print(SHA256, len(proof["fdes"]), "FDEs,", len(EDGES), "edges,", len(SAMPLES), "instruction checks")
    print("two builds, 52 raw-equal bytes, 52 corruption controls, no relocation masks")
    print(compiler)
    _, admission_end = im.exact_fde(ADMISSION)
    print("unpinned reconstruction sizes:", observed, "target admission FDE", admission_end - ADMISSION)


if __name__ == "__main__":
    main()
