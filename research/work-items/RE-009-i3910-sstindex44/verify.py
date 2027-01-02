"""Verify the #115 single-level SST index evidence. Never executes node code."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

import capstone

sys.path.insert(0, str(Path.cwd() / "tools"))
import unwind_compare_115 as unwind
from tables import check_tables
import visitor

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
DB = Path("src/node115-db")
ROCKS = DB / "vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINKS = ("rocksdb-snappy-source-link", "rocksdb-snappy-text-tail")
ROOTS = {
    0x5d60fa0: "DBImpl7GetImpl", 0x5f733c0: "Version3Get",
    0x6168780: "Footer10DecodeFrom", 0x616d2b0: "ReadFooterFromFile",
    0x6183f20: "FindOptionalMetaBlock", 0x6186e30: "ReadTablePropertiesHelper",
    0x5d34b20: "rocksdb_block_based_options_create",
    0x5eab0c0: "LookupKeyC2",
    0x5f40070: "TableCache3Get",
    0x60e6340: "CompressAndVerifyBlock", 0x60e7200: "WriteMaybeCompressedBlock",
    0x60e7880: "Builder10WriteBlock", 0x60e8ab0: "Builder3RepC2",
    0x60ebd40: "WriteIndexBlock", 0x60f3200: "BlockBasedTableBuilderC2",
    0x60f3850: "IndexBlockIter5value", 0x60f41b0: "IndexValueEE4Seek",
    0x60f5600: "Block16NewIndexIterator", 0x60f5f30: "ParseNextIndexKey",
    0x60f7b50: "IndexBlockIter8SeekImpl", 0x60fc480: "DataBlockIter14SeekForGetImpl",
    0x60ff3b0: "BlockBasedTable16NewIndexIterator",
    0x6100470: "ReadAndParseBlockFromFileINS_12Block_kIndex",
    0x6101730: "CreateIndexReader", 0x61051d0: "ReadPropertiesBlock",
    0x6108fd0: "NewDataBlockIterator", 0x610a100: "BlockBasedTable3Get",
    0x6114ec0: "MaybeReadBlockAndLoadToCacheINS_12Block_kIndex",
    0x6115a50: "RetrieveBlockINS_12Block_kIndex", 0x611ea20: "PrefetchIndexAndFilterBlocks",
    0x611fb10: "BlockBasedTable4Open", 0x6129240: "BinarySearchIndexReader11NewIterator",
    0x61295c0: "BinarySearchIndexReader6Create", 0x6129a00: "BlockBuilderC2",
    0x612a1b0: "BlockBuilder3Add", 0x6145440: "ShortenedIndexBuilder13AddIndexEntry",
    0x61471e0: "IndexBuilder18CreateIndexBuilder", 0x6147f70: "IndexReaderCommon14ReadIndexBlock",
    0x61481b0: "GetOrReadIndexBlock", 0x61537c0: "VerifyBlockChecksum",
    0x61572d0: "BlockFetcher17ReadBlockContents", 0x6167e30: "BlockHandle10DecodeFrom",
    0x61680c0: "IndexValue8EncodeTo", 0x6168220: "IndexValue10DecodeFrom",
    0x616c010: "UncompressBlockData", 0x616d030: "UncompressSerializedBlock",
    0x61bd4f0: "GetVarint32PtrFallback", 0x61bd540: "GetVarint64Ptr",
}
EDGES = {
    0x5d61401: 0x5eab0c0, 0x5d61ba1: 0x5f733c0, 0x5f738e8: 0x5f40070,
    0x611ffac: 0x616d2b0, 0x616da6a: 0x6168780, 0x6168fb2: 0x6167e30, 0x6168fd0: 0x6167e30,
    0x6105254: 0x6183f20, 0x6184058: 0x6167e30, 0x61056be: 0x6186e30, 0x61871fd: 0x61572d0,
    0x60f3477: 0x60e8ab0, 0x60ea330: 0x61471e0,
    0x6147413: 0x6129a00, 0x6147433: 0x6129a00,
    0x6147531: 0x6129a00, 0x6147551: 0x6129a00,
    0x614553f: 0x61680c0, 0x6145577: 0x61680c0,
    0x61455d7: 0x612a1b0, 0x6145623: 0x612a1b0,
    0x60ebf60: 0x60e7880, 0x60ec124: 0x60e7200,
    0x60e7917: 0x60e6340, 0x60e79a7: 0x60e7200,
    0x61205de: 0x61051d0, 0x61208de: 0x611ea20, 0x611eee9: 0x6101730,
    0x61019e2: 0x61295c0, 0x612975c: 0x6147f70, 0x6148357: 0x6147f70,
    0x61292a4: 0x61481b0, 0x612948a: 0x60f5600, 0x6148047: 0x6115a50,
    0x6115bd2: 0x6100470, 0x6115d3c: 0x6114ec0,
    0x6100738: 0x61572d0, 0x61158d9: 0x61572d0, 0x61596a8: 0x61537c0,
    0x6158797: 0x616d030, 0x616d054: 0x616c010,
    0x610a5eb: 0x60ff3b0, 0x610a88f: 0x6108fd0, 0x610a90d: 0x60fc480,
    0x60f7d05: 0x60f5f30, 0x60f7d50: 0x60f5f30,
    0x60f60b2: 0x6168220, 0x60f38f9: 0x6168220,
    0x616827d: 0x61bd540, 0x6168378: 0x6167e30, 0x61683d0: 0x61bd4f0,
}
# Constructor LEA, compiler vtable base, branch, vptr displacement and method.
SLOTS = (
    (0x6120531, 0x64d45d8, 0x5f401db, 0x58, 0x610a100),
    (0x6129677, 0x64d47d0, 0x60ff3c5, 0x10, 0x6129240),
    (0x610a50f, 0x64d41a0, 0x610a632, 0x28, 0x60f41b0),
    (0x60f5934, 0x64d41a0, 0x60f41c8, 0xd8, 0x60f7b50),
    (0x610a50f, 0x64d41a0, 0x610a664, 0x60, 0x60f3850),
)
# Inclusive instruction addresses. Each instruction is decoded from its FDE start.
SPANS = (
    (0x611ffa0, 0x611ffac), (0x6168fa1, 0x6168fd0), (0x6187294, 0x6187294),
    (0x6187692, 0x61876b3), (0x6187720, 0x6187720), (0x60f59ad, 0x60f59ad),
    (0x5d34b32, 0x5d34b53), (0x5d34b5e, 0x5d34b98), (0x5d34bdc, 0x5d34bf1),
    (0x5eab143, 0x5eab14f), (0x60f33d2, 0x60f3415), (0x60f3448, 0x60f3455),
    (0x60f3578, 0x60f3583), (0x60e9a16, 0x60e9a35), (0x60e9f5c, 0x60e9f7a),
    (0x60ea300, 0x60ea330), (0x61471fa, 0x6147217), (0x61473a0, 0x61473c3),
    (0x614743f, 0x6147484), (0x61474d2, 0x61474e1), (0x614755d, 0x614757d),
    (0x614548c, 0x61454a1), (0x61456a0, 0x61456f2), (0x614553f, 0x6145577),
    (0x61455d7, 0x61455e3), (0x612a29a, 0x612a2ae), (0x60ebf41, 0x60ebf60),
    (0x60ec110, 0x60ec124), (0x61204ca, 0x61204eb), (0x6120531, 0x6120563),
    (0x61053bc, 0x61053e4), (0x610540c, 0x6105430), (0x611ef4d, 0x611ef58),
    (0x610177b, 0x61017a6), (0x61017e8, 0x61017ea), (0x61019c0, 0x61019e2),
    (0x6129677, 0x6129682), (0x614801c, 0x6148047), (0x6129440, 0x612948a),
    (0x60f5621, 0x60f5648), (0x60f5707, 0x60f573e), (0x60f5934, 0x60f594c),
    (0x610a50f, 0x610a530), (0x610a5e5, 0x610a606), (0x60ff3b4, 0x60ff3c5),
    (0x610a62f, 0x610a67a), (0x60f41b0, 0x60f41c8), (0x60f7c2b, 0x60f7c46),
    (0x60f7c7a, 0x60f7c8a), (0x60f7ea0, 0x60f7ebe), (0x60f8240, 0x60f8255),
    (0x60f8270, 0x60f82be), (0x60f832c, 0x60f8337), (0x60f7cd4, 0x60f7d05),
    (0x60f7d50, 0x60f7d75), (0x60f7da4, 0x60f7da9), (0x60f8060, 0x60f807d),
    (0x60f81f4, 0x60f8219), (0x60f5f49, 0x60f5f89), (0x60f5fd5, 0x60f6019),
    (0x60f6068, 0x60f607d), (0x60f60a1, 0x60f60ca), (0x60f6160, 0x60f619a),
    (0x60f62f0, 0x60f6315), (0x60f637f, 0x60f63ae), (0x60f386b, 0x60f3891),
    (0x60f38b0, 0x60f38f9), (0x616824e, 0x6168251), (0x616829b, 0x61682cc),
    (0x61683a8, 0x61683ed), (0x610b8e7, 0x610b924), (0x610b97e, 0x610b997),
    (0x610a762, 0x610a765), (0x610a86e, 0x610a88f),
)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(buf):
    return sha256(buf).hexdigest()


def code(elf, extra=None):
    roots = ROOTS if extra is None else ROOTS | visitor.ROOTS
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies, fields, insns, sources = {}, {}, {}, {}
    for key in (*LINKS, "vendor-census"):
        path = WI / ("RE-002-node115-" + key)
        linked = key in LINKS
        meta = path / ("linked-comparison.json" if linked else "census.json")
        blob = path / ("linked-code.bin" if linked else "bodies.bin")
        doc = json.loads(meta.read_bytes())
        data = blob.read_bytes()
        sources[str(meta)] = digest(meta.read_bytes())
        sources[str(blob)] = digest(data)
        need((doc["target_sha256"] if linked else doc["target"]["sha256"]) == TARGET, key)
        need((doc["code_sha256"] if linked else doc["bodies"]["sha256"]) == digest(data), key)
        for rec in doc["records"]:
            a, stop = rec["start"], rec["end"]
            if a not in roots or a in bodies:
                continue
            fde = elf.fdes[a]
            need(stop == fde["end"], hex(a))
            if linked:
                need(fde["fde"] == rec["fde"], hex(a))
                build, = rec["builds"]
                name, unit = build["symbol"], build["unit"]
                off, want = rec["offset"], rec["sha256"]
                for k, kind, sym, to, add in build["fields"]:
                    if add == -4 and kind in (2, 4, 42):
                        fields[a + k] = kind, sym, to
            else:
                need(rec["raw_equal"] and not rec["relocations"], hex(a))
                off, want = rec["source_offset"], rec["source_body_sha256"]
                unit, name = rec["member"], rec["symbol"]
            body = data[off:off + stop - a]
            need(roots[a] in name, f"{a:x} {name}")
            need(digest(body) == want and body == elf.body(a, stop - a), name)
            bodies[a] = dict(name=name, unit=unit, packet=key, offset=off, fde=hex(fde["fde"]),
                             end=hex(stop), length=stop-a, sha256=want)
            pc = a
            for here, size, op, args in md.disasm_lite(body, a):
                need(here == pc, hex(pc))
                insns[pc] = body[pc-a:pc-a+size], (op + " " + args).strip()
                pc += size
            need(pc == stop, "incomplete disassembly " + name)
    need(bodies.keys() == roots.keys(), [hex(a) for a in roots.keys() - bodies.keys()])

    calls = {}
    for pc, to in EDGES.items():
        raw, text = insns[pc]
        kind, sym, dst = fields[pc + 1]
        need(kind in (2, 4) and dst == to and sym in (
             bodies[to]["name"], bodies[to]["name"].replace("C2E", "C1E")), (hex(pc), sym))
        def reaches(data):
            return (len(data) == 5 and data[0] == 0xe8
                    and pc+5+struct.unpack("<i", data[1:])[0] == to)
        need(reaches(raw) and not reaches(raw[:1] + bytes([raw[1] ^ 1]) + raw[2:]), text)
        calls[hex(pc)] = [text, sym]
    virtual = {}
    for ctor, base, pc, displacement, to in SLOTS:
        kind, sym, dst = fields[ctor + 3]
        need(kind == 42 and sym.startswith("_ZTV") and dst == base, sym)
        raw, text = insns[ctor]
        need(text.startswith("lea ") and ctor+7+int.from_bytes(raw[3:], "little", signed=True) == base, text)
        cell = base + 16 + displacement
        expected = ("jmp" if pc == 0x60ff3c5 else "call") + f" qword ptr [rax + {displacement:#x}]"
        need(insns[pc][1] == expected, hex(pc))
        need(elf.slots.get(cell) == hex(to) and elf.slots.get(cell+8) != hex(to), hex(cell))
        virtual[hex(pc)] = dict(initializer=hex(ctor), symbol=sym, vptr=hex(base+16),
                                cell=hex(cell), target=hex(to), instruction=expected)
    properties = {}
    for pc, addr, term in ((0x61053b5, 0x6507460, "kIndexType"),
                            (0x6187692, 0x65086e0, "kIndexKeyIsUserKey"),
                            (0x61876ac, 0x65086c0, "kIndexValueIsDeltaEncoded")):
        kind, name, dst = fields[pc+3]
        raw, text = insns[pc]
        need(kind == 42 and term in name and dst == addr and text.startswith("lea "), term)
        need(pc+7+struct.unpack("<i", raw[3:])[0] == addr, text)
        properties[hex(pc)] = [text, hex(addr), name]
    kind, sym, addr = fields[0x614801f]
    need(kind == 42 and "UncompressionDict12GetEmptyDict" in sym and addr == 0x65001a0, sym)
    need(0x6148023 + struct.unpack("<i", insns[0x614801c][0][3:])[0] == addr, sym)
    constants = {}
    for pc, addr, value in ((0x5d34b5e, 0x459c38, "0000000005000000"),
                            (0x5d34b73, 0x452550, "0100")):
        raw, text = insns[pc]
        need(pc + len(raw) + struct.unpack("<i", raw[-4:])[0] == addr, text)
        r = elf.secs[".rodata"]
        k = addr - r["address"]
        n = len(value) // 2
        need(0 <= k <= r["size"] - n, hex(addr))
        off = r["offset"] + k
        need(elf.data[off:off+n].hex() == value, hex(pc))
        constants[hex(pc)] = [hex(addr), value]
    excerpts = []
    for lo, hi in SPANS:
        need(lo in insns and hi in insns, f"unaligned {lo:x} {hi:x}")
        rows = []
        while lo <= hi:
            data, text = insns[lo]
            rows.append(f"{lo:x} {text}")
            lo += len(data)
        excerpts.append(rows)
    if extra is not None:
        extra["static"] = visitor.evidence(elf, bodies, fields, insns)
    return dict(sources=sources, bodies={hex(k): v for k,v in bodies.items() if k in ROOTS},
                calls=calls, virtual=virtual, index_dictionary=[hex(0x65001a0),sym],
                constants=constants, property_names=properties, excerpts=excerpts)


def inputs(root):
    # Native archives are attested by the earlier independent build. The
    # replayable logs identify all actual local source and output hashes.
    artifacts = {}
    base_log = (WI / "RE-009-i3910-blocks41/native.log").read_text()
    for log in ("native.log", "rust.log"):
        text = (HERE / log).read_text()
        all_hashes = re.findall(r"(?m)^([a-f0-9]{64})  (\S+)$", text)
        for expected, name in all_hashes:
            if name.endswith(".a"):
                need(expected + "  " + name in base_log, name)
            else:
                if name.startswith("src/"):
                    path = (root if name.endswith("/block_contents/index.rs") else Path(".")) / name
                elif "/" in name:
                    path = ROCKS / name
                else:
                    path = HERE / name
                data = path.read_bytes()
                if name == visitor.INDEX:
                    data = visitor.change(data, "visitor.patch", reverse=True)
                need(digest(data) == expected, name)
            artifacts[name] = expected
        if log == "rust.log":
            need("test result: ok. 6 passed; 0 failed" in text and
                 "8 logical indexes, 896 native seeks" in text and
                 "total (10, 415, 105, 40)" in text, "Rust oracle")
        else:
            need(text.endswith((HERE / "observations.log").read_text()), "native log tail")
    need(len([x for x in artifacts if x.endswith(".a")]) == 6, "licensed archives")
    need("src/node115-db/src/block_reader/block_contents/index.rs" in artifacts and
         {"fixtures.txt", "entries.txt", "lookups.txt", "sequences.txt"} <= artifacts.keys(),
         "unbound fixtures")
    return artifacts


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--staged-root", type=Path, default=Path("."),
                        help="Alternate root for the new Rust file before integration")
    parser.add_argument("--save", action="store_true", help="Write records.json into this packet")
    args = parser.parse_args()
    target = unwind.load_target()
    need(digest(target.data) == TARGET, "node #115 only")
    extra = dict(target=TARGET)
    static = code(target, extra)
    checked = inputs(args.staged_root)
    extra["observations"] = visitor.observations(args.staged_root, checked)
    observations = check_tables()
    need(observations["layout"] == {
        "t.index_type": [0x20, 1, 0], "t.checksum": [0x30, 1, 4],
        "t.block_size": [0x58, 8, 4096], "t.index_block_restart_interval": [0x68, 4, 1],
        "t.format_version": [0xd0, 4, 5], "t.enable_index_compression": [0xd4, 1, 1],
        "t.block_align": [0xd5, 1, 0], "p.index_key_is_user_key": [0x28, 8, 0],
        "p.index_value_is_delta_encoded": [0x30, 8, 0]}, "RocksDB ABI probe")
    result = dict(target=TARGET, capstone=capstone.__version__, static=static, inputs=checked,
                  observations=observations)
    path = HERE / "records.json"
    if args.save:
        path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    need(json.loads(path.read_bytes()) == result, "saved evidence differs")
    extension = HERE / "visitor.json"
    if args.save:
        extension.write_text(json.dumps(extra, indent=2, sort_keys=True) + "\n")
    need(json.loads(extension.read_bytes()) == extra, "successor evidence differs")
    print("target", TARGET, "static only")
    print("compiler bodies", len(static["bodies"]), "bytes", sum(
        v["length"] for v in static["bodies"].values()), "masks 0")
    print("direct calls and wrong displacement controls", len(static["calls"]))
    print("virtual dispatch and adjacent slot controls", len(static["virtual"]))
    print("RIP-relative option constants", len(static["constants"]), "excerpt ranges", len(SPANS))
    print("SSTs 10 blocks 70 queries 415 hits 105 misses 310 multi-read 96 no-handle 40 first-key skips 20")
    print("internal separators 8 logical indexes, 896 native snapshot seeks")
    print("additional successor bodies", len(visitor.ROOTS), "bytes", sum(
        v["length"] for v in extra["static"]["bodies"].values()), "masks 0")
    print("415 complete traces, 471 data reads, 120 exhausted, 96 successors, 24 successor gaps")
    print("80 skip_filters controls, 20 extra first reads and 24 extra successor reads")
    print("OK")


if __name__ == "__main__":
    main()
