"""RE-012. #115 initial checked-stream greeting, decode and two field formatters."""
import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

OUTER = 0x2b40880
GROUP = 0x2b415d0
ID = 0x2c7bc50
FIELDS = {
    GROUP: ("BroadcastGroup", [(20, 0x606b99, b"SplitClientBlocks"), (27, 0x606b92, b"Default")]),
    ID: ("TcpId", [(14, 0x45a154, b"Live")]),
}
EDGES = [
    (0x2acd482, "e8", 0x2b79e30), (0x2ad14e2, "e8", 0x2b79e30),
    (0x2b79eb1, "e8", 0x2b788e0), (0x2b79f70, "e8", 0x2700010),
    (0x27000fc, "e8", 0x2ce1590), (0x2700195, "e8", 0x2ce1590),
    (0x2ce15ef, "e8", 0x2cd79c0), (0x2ce1662, "e8", 0x2cd79c0),
    (0x2ce1680, "488d35", 0x4553c0), (0x2ce1689, "488d3d", 0x60f742),
    (0x2ce16ed, "488d35", 0x606dc4), (0x2ce16f9, "4c8d0d", 0x451270),
    (0x2b408a5, "488d35", 0x606b64), (0x2b408c1, "488d35", 0x606b6f),
    (0x2b408c8, "4c8d05", 0x644a608), (0x2b408e7, "488d35", 0x606b78),
    (0x2b408ee, "4c8d05", 0x644a628), (0x2b40903, "488d35", 0x606b87),
    (0x2b4090a, "4c8d05", 0x644a648), (0x2ad17a3, "ff15", 0x64e7348),
    (0x2ad17ab, "0f84", 0x2ad1cdd), (0x2ad1d1d, "488d0d", 0x6055cf),
    (0x2acd967, "ff15", 0x64e7318), (0x2ad1880, "ff15", 0x64e7318),
    (0x2ad1605, "488d05", 0x6055fa), (0x2acd608, "488d05", 0x6055fa),
    (0x2ad1782, "0f84", 0x2ad188e), (0x2acd888, "0f84", 0x2acd975),
]
CHECKS = {
    0x2acd44e: "48c78348220000e8030000", 0x2ad14ac: "48c78348220000e8030000",
    0x2ad14ce: "488db328220000488dbc24a0020000", 0x2acd470: "488db328220000488dbc24d0020000",
    0x2b79e69: "488b732048897328", 0x2b79f4c: "488b4b28", 0x2b79f75: "807c2438127556",
    0x2b79f7c: "0fb64424390fb64c243a4531e4", 0x2b79fad: "4588264188460141884e02",
    0x2ad1503: "440fb6b424a10200000fb6ac24a2020000",
    0x2acd4f3: "440fb6a424d1020000440fb6b424d2020000",
    0x2acd7c1: "4180e4014488a3062200004180e6014488b307220000",
    0x2ad16c0: "4180e6014488b3062200004080e5014088ab07220000",
    0x2acd959: "0fb69306220000", 0x2ad1872: "0fb69306220000",
    0x2ad1793: "80bb06220000017515", 0x2ad185b: "4080fd44",
    0x27000db: "48c7442440010000004c8974244848c744246000000000",
    0x2700118: "4c3b6424580f823f04000041b512",
    0x2ce15dd: "b10880fb027335", 0x2ce1602: "85d2745283fa010f85d9000000",
    0x2ce1675: "85c94c89f00f849f000000", 0x2ce171f: "88580140886802c60012",
    0x2cd79d4: "4883c004488946204839c87608c60702",
}
LITERALS = {
    0x606b64: b"TcpGreetingsend_abcibroadcast_groupid", 0x606dc4: b"BroadcastGroup",
    0x60f742: b"TcpId", 0x6055fa: b"could not read tcp greeting",
    0x6055cf: b"closing gossip stream because no quorum yet",
    0x4553c0: bytes(16), 0x451270: struct.pack("<4I", 0, 0, 0, 1),
}
SLOTS = {0x644a620: 0x2a5e1a0, 0x644a640: GROUP, 0x644a660: ID,
         0x64e7348: 0x4fb98f0, 0x64e7318: 0x5a628d0}


def read(im, pc, size):
    off = im.offset(pc)
    return im.blob[off:off+size]


def body(im, start):
    _, end = im.exact_fde(start)
    return read(im, start, end-start)


def binding(raw, start, off):
    return start + off + 4 + struct.unpack_from("<i", raw, off)[0]


def authenticate(im):
    functions = [0x2accee0, 0x2ad0db0, 0x2b79e30, 0x2b788e0, 0x2700010, 0x2ce1590,
                 0x2cd79c0, OUTER, *SLOTS.values()]
    fdes, edges = [], []
    for start in sorted(functions):
        raw = body(im, start)
        fdes.append(dict(start=hex(start), end=hex(start+len(raw)), file_offset=im.offset(start),
                         sha256=digest(raw)))
    for pc, prefix, address in EDGES:
        op = bytes.fromhex(prefix)
        raw = read(im, pc, len(op)+4)
        require(im.fde(pc)[0] in functions and raw.startswith(op) and binding(raw, pc, len(op)) == address,
                f"reference at {pc:#x}")
        edges.append(dict(pc=hex(pc), target=hex(address), raw=raw.hex()))
    for pc, expected in CHECKS.items():
        require(read(im, pc, len(expected)//2).hex() == expected, f"instruction at {pc:#x}")
    for va, expected in LITERALS.items():
        require(read(im, va, len(expected)) == expected, f"literal at {va:#x}")
    for slot, dst in SLOTS.items():
        require(im.relative()[slot] == dst, "vtable or helper slot")
    return dict(fdes=fdes, edges=edges, checks={hex(k): v for k, v in CHECKS.items()},
                slots={hex(k): hex(v) for k, v in SLOTS.items()},
                literals={hex(k): v.hex() for k, v in LITERALS.items()})


def compile_record(obj, im):
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"]+s["size"]] for s in secs}
    funcs = {sym: (b, rs) for syms, b, rs in object_functions(obj) for sym in syms}
    records, controls, source = [], [], b""
    for start, (name, bindings) in FIELDS.items():
        sym, = [n for n in funcs if f"greeting..{name}$u20$as$u20$core..fmt..Debug" in n]
        code, rels = funcs[sym]
        native = body(im, start)
        require(rels == [(off, 2, -4) for off, _, _ in bindings], "PC32 relocations")
        targets = {}
        for off, info, addend in struct.iter_unpack("<QQq", data[".rela.text." + sym]):
            _, _, _, ndx, value, _ = struct.unpack_from("<IBBHQQ", data[".symtab"], (info >> 32) * 24)
            targets[off] = (secs[ndx]["name"], value + addend + 4)
        fields = []
        for off, dst, literal in bindings:
            section, at = targets[off]
            require(section.startswith(".rodata") and data[section][at:at+len(literal)] == literal, "source text")
            require(binding(native, start, off) == dst and read(im, dst, len(literal)) == literal, "native text")
            fields.append(dict(offset=off, address=hex(dst), text=literal.decode()))
        masks = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a in rels]
        result = compare(code, native, masks)
        require(result["relocation_qualified"], "formatter instructions")
        masked = {off+i for off, _, _ in rels for i in range(4)}
        for pos in range(len(native)):
            altered = bytearray(native)
            altered[pos] ^= 1
            require(compare(code, altered, masks)["relocation_qualified"] == (pos in masked), "mask control")
            if pos in masked:
                off, dst = next((o, d) for o, d, _ in bindings if o <= pos < o+4)
                require(binding(altered, start, off) != dst, "masked change")
        controls.append(dict(instruction_changes=len(code)-len(masked), changed_bindings=len(masked)))
        records.append(dict(start=start, end=start+len(code), name=name, source_offset=len(source),
                            source_body_sha256=digest(code), target_body_sha256=digest(native),
                            target_hex=native.hex(), relocations=masks, bindings=fields, comparison=result))
        source += code
    debug, = [v for n, v in funcs.items() if "greeting..TcpGreeting$u20$as$u20$core..fmt..Debug" in n]
    decoder, = [v for n, v in funcs.items() if "greeting..TcpGreeting$u20$as$u20$bincode_fork..de..Decode" in n]
    masks = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a in debug[1]]
    overlap = compare(debug[0], body(im, OUTER), masks)
    require(overlap["relocation_qualified"], "existing outer Debug")
    return source, dict(records=records, controls=controls, existing_outer=dict(comparison=overlap,
                         relocations=masks, source_hex=debug[0].hex(), target_hex=body(im, OUTER).hex()),
                        decoder=dict(source_hex=decoder[0].hex(), target_hex=body(im, 0x2ce1590).hex(),
                                     source_bytes=len(decoder[0]), target_bytes=len(body(im, 0x2ce1590)),
                                     source_relocations=decoder[1]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    im = load_image()
    proof = authenticate(im)
    require(not args.objects[0].samefile(args.objects[1]), "independent builds")
    first, second = (compile_record(f.read_bytes(), im) for f in args.objects)
    require(first == second, "two-build comparison")
    raw, report = first
    result = dict(target_sha256=SHA256, **proof, **report)
    for name, content in [("rebuilt.hex", raw.hex()+"\n"), ("records.json", json.dumps(result, indent=2)+"\n")]:
        path = HERE / name
        if args.write:
            path.write_text(content, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == content, "stale " + name)
    print(SHA256, len(proof["fdes"]), "FDEs,", len(EDGES), "operands,", len(CHECKS), "instruction samples")
    print("two builds, 76 selected bytes, 64 raw equal, 12 PC32, 76 controls")
    print("existing 253-byte Debug not counted again, decoder", report["decoder"]["source_bytes"],
          "vs", report["decoder"]["target_bytes"])


if __name__ == "__main__":
    main()
