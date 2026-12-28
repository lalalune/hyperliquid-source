"""Recheck the #115 table read chain and the two LZ4 size encodings offline."""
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

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
DB = Path("src/node115-db")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "1bdddf242ac2536315b5dd94124278076208a1f1"
LINKS = ("rocksdb-snappy-source-link", "rocksdb-snappy-text-tail", "lz4-source-link")
ROOTS = {
    0x5d33cb0: "rocksdb_open", 0x5e65530: "DB4Open", 0x5e65470: "DB4Open",
    0x5e62c50: "DBImpl4Open", 0x5d85480: "DBImplC2",
    0x5d356e0: "rocksdb_options_set_block_based_table_factory",
    0x60dbd80: "NewBlockBasedTableFactory", 0x60db710: "BlockBasedTableFactoryC2",
    0x5d34e40: "rocksdb_get_pinned", 0x5d2d0e0: "StackableDB3Get",
    0x5d48510: "DefaultColumnFamily", 0x5d62af0: "DBImpl3Get", 0x5d623e0: "DBImpl3Get",
    0x5d60fa0: "DBImpl7GetImpl", 0x5f733c0: "Version3Get", 0x5f40070: "TableCache3Get",
    0x5f3f6c0: "TableCache9FindTable", 0x5f3de70: "TableCache14GetTableReader",
    0x60dae50: "BlockBasedTableFactory14NewTableReader",
    0x611fb10: "BlockBasedTable4Open", 0x61051d0: "ReadPropertiesBlock",
    0x5d8b3c0: "CompressionTypeToString", 0x610a100: "BlockBasedTable3Get",
    0x6108fd0: "NewDataBlockIterator", 0x6108b70: "RetrieveBlock",
    0x6100110: "ReadAndParseBlockFromFile", 0x6107ff0: "MaybeReadBlockAndLoadToCache",
    0x61572d0: "BlockFetcher17ReadBlockContents", 0x61537c0: "VerifyBlockChecksum",
    0x616d030: "UncompressSerializedBlock", 0x616c010: "UncompressBlockData",
    0x61bd4f0: "GetVarint32PtrFallback", 0x62ed7a0: "LZ4_createStreamDecode",
    0x62ed7f0: "LZ4_setStreamDecode", 0x62ed820: "LZ4_decompress_safe_continue",
    0x62ed7c0: "LZ4_freeStreamDecode", 0x62eb080: "LZ4_decompress_safe",
}
EDGES = {
    0x5d33cf4: 0x5e65530, 0x5e661b5: 0x5e65470, 0x5e65490: 0x5e62c50,
    0x5e62f8e: 0x5d85480, 0x5d356f5: 0x60dbd80, 0x60dbda0: 0x60db710,
    0x5d62be1: 0x5d60fa0, 0x5d61ba1: 0x5f733c0, 0x5f738e8: 0x5f40070,
    0x5f40636: 0x5f3f6c0, 0x5f3fceb: 0x5f3de70, 0x60daf48: 0x611fb10,
    0x61205de: 0x61051d0, 0x61057aa: 0x5d8b3c0, 0x6105989: 0x63f0aa0,
    0x610a88f: 0x6108fd0, 0x61091fd: 0x6108b70, 0x61093f9: 0x6108b70,
    0x6108cdf: 0x6100110, 0x6108e34: 0x6107ff0, 0x61003d8: 0x61572d0,
    0x61089f5: 0x61572d0, 0x61596a8: 0x61537c0, 0x6158797: 0x616d030,
    0x616d054: 0x616c010, 0x616c8ea: 0x61bd4f0, 0x616c73a: 0x62ed7a0,
    0x616c86c: 0x62ed7f0, 0x616c77c: 0x62ed820, 0x616c78e: 0x62ed7c0,
    0x62ed7ae: 0x63f1a30, 0x62eda96: 0x62eb080,
}
# Short disassembly excerpts, each decoded from the start of a matched FDE.
EXCERPTS = (
    (0x5d8549a, 0x5d854d1), (0x60db73c, 0x60db762), (0x6120522, 0x6120566),
    (0x5d34ea5, 0x5d34ef7), (0x5d34fb0, 0x5d34fd0), (0x5d62b16, 0x5d62b3e),
    (0x5f3e864, 0x5f3e89b), (0x5f3e9c8, 0x5f3e9d7), (0x5f4015e, 0x5f401de),
    (0x5f406a4, 0x5f406d2), (0x5f40960, 0x5f40967), (0x5f40780, 0x5f4079e),
    (0x5f405c5, 0x5f405d5),
    (0x61057a5, 0x61057e3), (0x6105970, 0x6105998), (0x5d8b3c8, 0x5d8b3e7),
    (0x6108c39, 0x6108c49), (0x6108cbe, 0x6108ce4), (0x6100110, 0x610012d),
    (0x61001a2, 0x61001e4), (0x610020e, 0x6100291), (0x610836c, 0x610837c),
    (0x610885b, 0x6108877), (0x61089da, 0x61089fa), (0x6158f90, 0x6158fc0),
    (0x6158fe3, 0x6158ff4), (0x615974c, 0x6159773), (0x615748d, 0x61574a3),
    (0x615870e, 0x615879c), (0x616d030, 0x616d059), (0x616c01e, 0x616c05c),
    (0x616c09d, 0x616c0ec), (0x616c1d4, 0x616c1fb), (0x616c318, 0x616c326),
    (0x616c6f0, 0x616c7a9),
    (0x616c868, 0x616c876), (0x616c8a0, 0x616c925), (0x616cd76, 0x616cd91),
    (0x61bd4f0, 0x61bd53b), (0x62ed7a0, 0x62ed7b3), (0x62ed7f0, 0x62ed81d),
    (0x62ed820, 0x62ed85d), (0x62eda90, 0x62eda9d),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def flip(data, pos):
    return data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1:]


def code(target):
    sources, files, spans, fields, insns = {}, {}, {}, {}, {}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for key in (*LINKS, "vendor-census"):
        directory = WI / ("RE-002-node115-" + key)
        linked = key in LINKS
        index = directory / ("linked-comparison.json" if linked else "census.json")
        bundle = directory / ("linked-code.bin" if linked else "bodies.bin")
        doc = json.loads(index.read_bytes())
        blob = bundle.read_bytes()
        files[str(index)] = digest(index.read_bytes())
        files[str(bundle)] = digest(blob)
        require((doc["target_sha256"] if linked else doc["target"]["sha256"]) == TARGET, key)
        require((doc["code_sha256"] if linked else doc["bodies"]["sha256"]) == digest(blob), key)
        if key == LINKS[0]:
            rodata = doc["sections"][".rodata"]
        for row in doc["records"]:
            start, end = row["start"], row["end"]
            if start not in ROOTS or start in sources:
                continue
            fde = target.fdes[start]
            require(end == fde["end"], hex(start))
            if linked:
                require(fde["fde"] == row["fde"], hex(start))
                build, = row["builds"]
                sym, unit = build["symbol"], build["unit"]
                offset, want = row["offset"], row["sha256"]
                for k, kind, s, addr, add in build["fields"]:
                    if kind == 42 and add == -4 and s in (
                            "_ZTVN7rocksdb6DBImplE", "_ZTVN7rocksdb22BlockBasedTableFactoryE",
                            "_ZTVN7rocksdb15BlockBasedTableE"):
                        fields[start+k-3] = (start, s, addr)
                    if kind in (2, 4) and add == -4:
                        fields[start + k - 1] = (start, s, addr)
            else:
                require(row["raw_equal"] and not row["relocations"], hex(start))
                sym, unit = row["symbol"], row["member"]
                offset, want = row["source_offset"], row["source_body_sha256"]
            body = blob[offset:offset + end - start]
            require(ROOTS[start] in sym and digest(body) == want, sym)
            require(body == target.body(start, end - start), sym)
            sources[start] = sym
            spans[hex(start)] = dict(packet=key, name=sym, unit=unit, size=len(body),
                                     offset=offset, fde=hex(fde["fde"]), sha256=want)
            last = start
            for pc, size, op, args in decoder.disasm_lite(body, start):
                require(pc == last, hex(pc))
                insns[pc] = (start, body[pc-start:pc-start+size], (op + " " + args).strip())
                last += size
            require(last == end, sym)
    require(sources.keys() == ROOTS.keys(), "incomplete compiler record set")
    external = {0x63f0aa0: "memcmp", 0x63f1a30: "calloc"}
    calls = {}
    for pc, (start, sym, addr) in sorted(fields.items()):
        if pc in EDGES:
            name = (sources | external)[addr]
            if pc in (0x5e62f8e, 0x60dbda0):
                name = name.replace("C2E", "C1E")  # complete vs base constructor
            require(EDGES[pc] == addr and sym == name, hex(pc))
        elif start != 0x616c010 or not re.search("snappy|inflate|BZ2_|ZSTD_", sym):
            continue
        owner, raw, dis = insns[pc]
        op = b"\xe9" if pc == 0x62ed7ae else b"\xe8"
        def matches(b):
            return len(b) == 5 and b[:1] == op and pc+5+struct.unpack_from("<i", b, 1)[0] == addr
        require(owner == start and matches(raw) and not matches(flip(raw, 1)), dis)
        calls[hex(pc)] = dict(owner=hex(owner), name=sym, to=hex(addr), instruction=dis)
    require(all(hex(pc) in calls for pc in EDGES), "missing direct edge")
    excerpts = []
    for lo, hi in EXCERPTS:
        rows = []
        while lo < hi:
            owner, raw, dis = insns[lo]
            rows.append(f"{lo:x} {dis}")
            lo += len(raw)
        require(lo == hi, "excerpt is not instruction aligned")
        excerpts.append(rows)
    return files, spans, calls, excerpts, insns, rodata, fields


def dispatch(target, insns, rodata):
    section = target.secs[".rodata"]

    def read(va, n):
        k = va - section["address"]
        require(0 <= k <= section["size"] - n, hex(va))
        off = section["offset"] + k
        return target.data[off:off+n]

    def lea(pc):
        _, raw, _ = insns[pc]
        require(len(raw) == 7 and raw[:2] == b"\x48\x8d" and raw[2] & 0xc7 == 5, hex(pc))
        return pc + 7 + struct.unpack_from("<i", raw, 3)[0]

    require(digest(read(rodata["first"], rodata["end"] - rodata["first"])) ==
            rodata["sha256"], "source-linked rodata")
    tables = {}
    for pc, va in [(0x5d8b3d2, 0x96d4f0), (0x616c0b3, 0x97ba60), (0x616c0d8, 0x97bb64)]:
        require(lea(pc) == va and rodata["first"] <= va <= rodata["end"] - 260, hex(pc))
        data = read(va, 260)
        rows = [va + rel for rel in struct.unpack("<65i", data)]
        owner = insns[pc][0]
        require(all(insns[x][0] == owner for x in rows), "cross-function destination")
        tables[hex(va)] = list(map(hex, rows))
        if va == 0x96d4f0:
            names = {}
            for i, name in enumerate(["NoCompression", "Snappy", "Zlib", "BZip2",
                                      "LZ4", "LZ4HC", "Xpress", "ZSTD"]):
                text = lea(rows[i])
                require(read(text, len(name)+1) == name.encode()+b"\0", name)
                names[str(i)] = [hex(text), name]
            continue
        old = va == 0x97ba60
        lz = 0x616c318 if old else 0x616c8a0
        want = [0x616c840] * 65
        want[1:8] = [0x616c3e8, 0x616c5d3 if old else 0x616c947,
                     0x616c4c3 if old else 0x616c9c3, lz, lz, 0x616c928, 0x616c0f0]
        want[64] = want[7]
        require(rows == want, hex(va))
        for tag in (4, 5):
            bad = flip(data, 4 * tag)
            require([va + rel for rel in struct.unpack("<65i", bad)] != want, "shifted LZ4 arm")
    msg = b"Unsupported compression method for this build\0"
    require(read(lea(0x616c4ab), len(msg)) == msg, "Xpress diagnostic")
    return dict(group=rodata, tables=tables, names=names)


def receivers(target, insns, fields):
    # ELF64 RELATIVE addends are link-time VAs. No dynamic loader or process.
    rel = target.secs[".rela.dyn"]
    relocations = {}
    for slot, kind, addr in struct.iter_unpack(
            "<QQq", target.data[rel["offset"]:rel["offset"]+rel["size"]]):
        if kind == 8:
            relocations.setdefault(slot, []).append(addr)

    def relative(slot, addr):
        return relocations.get(slot) == [addr]

    origins = {}
    for start, call, dest in [(0x2698f40, 0x2698f77, 0x2a0d810),
                              (0x2a0d810, 0x2a0d87c, 0x64e6f60)]:
        fde = target.fdes[start]
        data = target.body(start, fde["end"]-start)
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        pcs = {pc: data[pc-start:pc-start+size]
               for pc, size, _, _ in decoder.disasm_lite(data, start)}
        op = bytes.fromhex("e8" if start == 0x2698f40 else "ff15")
        require(pcs[call] == op + struct.pack("<i", dest-call-len(op)-4), hex(call))
        origins[hex(start)] = dict(fde=hex(fde["fde"]), size=len(data), sha256=digest(data),
                                   pc=hex(call), destination=hex(dest))
    require(relative(0x64e6f60, 0x5d34e40), "get_pinned")
    require(relative(0x64ed070, 0x5d2d0e0), "StackableDB::Get")
    require(insns[0x5d34ee7][1] == bytes.fromhex("4c3b35") +
            struct.pack("<i", 0x64ed070-0x5d34eee), "StackableDB comparison")
    require(insns[0x5d62b16][1] == bytes.fromhex("488d15") +
            struct.pack("<i", 0x5d623e0-0x5d62b1d), "Get overload comparison")
    vtables = {}
    # Addresses of constructor LEA, vtable symbol, byte slot and selected method.
    for pc, table, slot, method in [
        (0x5d854c2, 0x64c9358, 0x3e8, 0x5d48510),
        (0x5d854c2, 0x64c9358, 0xf0, 0x5d62af0),
        (0x5d854c2, 0x64c9358, 0x108, 0x5d623e0),
        (0x60db73c, 0x64d39a8, 0xa0, 0x60dae50),
        (0x6120531, 0x64d45d8, 0x58, 0x610a100),
    ]:
        start, symbol, va = fields[pc]
        require(va == table and insns[pc][0] == start, symbol)
        require(insns[pc][1] == bytes.fromhex("488d05") +
                struct.pack("<i", table-pc-7), symbol)
        cell = table+16+slot
        require(relative(cell, method) and not relative(cell+8, method), hex(cell))
        vtables[hex(cell)] = dict(symbol=symbol, constructor_lea=hex(pc), vptr=hex(table+16),
                                  slot=hex(slot), method=hex(method))
    return dict(point=origins, relative={"0x64e6f60": "0x5d34e40", "0x64ed070": "0x5d2d0e0"},
                vtables=vtables)


def fixtures(proposal):
    files = {}
    for name in ("success", "native", "vectors"):
        log = (HERE / f"{name}.log").read_text(encoding="utf-8")
        for h, path in re.findall(r"(?m)^([a-f0-9]{64})  (\S+)$", log):
            if path.startswith("src/node115-db/"):
                if path.endswith(("Cargo.lock", "Cargo.toml")):
                    continue  # unrelated features may advance after this packet
                source = proposal / path
            elif path.startswith("research/"):
                source = HERE / Path(path).name
            elif path.startswith(("librocksdb-sys-", "lz4-sys-1.11.")):
                source = DB / "vendor" / path
            elif path in ("current.txt", "pinned.txt"):
                source = HERE / "expected.txt"
            else:
                continue
            require(digest(source.read_bytes()) == h, path)
            files[path] = h
    for path in ("table/block_based/block_based_table_reader.cc",
                 "table/block_based/block_based_table_reader.h"):
        p = DB / "vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb" / path
        files[str(p)] = digest(p.read_bytes())
    require(files["current.txt"] == files["pinned.txt"], "native disagreement")
    require(sum(k.startswith("src/node115-db/") and k.endswith(".rs") for k in files) == 3,
            "expected three Rust sources")
    neg = (HERE / "negative.log").read_text(encoding="utf-8")
    require("UnsupportedCompression(4)" in neg, "baseline must reject LZ4")
    test = (proposal / DB / "tests/sst_lz4_block_reader.rs").read_text(encoding="utf-8")
    short = test[:test.index("fn footer(")] + test[test.index("#[test]"):test.index(
        "#[test]", test.index("#[test]")+1)]
    require(digest(short.encode()) in neg, "wrong baseline test")
    for key, passed in [("full", 201), ("success", 11)]:
        log = (HERE / f"{key}.log").read_text(encoding="utf-8")
        n = re.findall(r"(?m)^test result: ok\. (\d+) passed; 0 failed;", log)
        require(sum(map(int, n)) == passed, key)
    require((HERE / "vectors.log").read_text(encoding="utf-8").count("PASS 4680 blocks, 25113244 decoded bytes") == 2,
            "vector logs")
    options = WI / "RE-009-i3910-option-audit/native.log"
    defaults = options.read_text(encoding="utf-8")
    for shard in ("Exchange", "Rpc", "EvmState"):
        require(f"persisted {shard} only=default mode=snappy bottom=inherit " in defaults, shard)
        section = defaults.split(f"persisted {shard} ", 1)[1].split(f"verified {shard} ", 1)[0]
        require("table family=default compression=Snappy" in section, "writer fixture")
    files[str(options)] = digest(options.read_bytes())
    refresh = options.with_name("refresh.log")
    for lib in ["librocksdb.a", "libsnappy.a"]:
        line, = [s for s in refresh.read_text(encoding="utf-8").splitlines() if s.endswith("  "+lib)]
        require(line in (HERE / "native.log").read_text(encoding="utf-8").splitlines(), lib)
    files[str(refresh)] = digest(refresh.read_bytes())
    return files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--proposal", type=Path, default=Path.cwd())
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    target = unwind.load_target()
    require(unwind.SHA256 == TARGET, "unexpected artifact")
    files, spans, calls, excerpts, insns, group, fields = code(target)
    switch = dispatch(target, insns, group)
    result = dict(base=BASE, target_sha256=TARGET, compiler_files=files, fdes=spans, calls=calls,
                  excerpts=excerpts, dispatch=switch, receivers=receivers(target, insns, fields),
                  fixture_sources=fixtures(args.proposal))
    out = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.export:
        args.export.write_text(out, encoding="utf-8")
    else:
        require((HERE / "records.json").read_text(encoding="utf-8") == out, "record drift")
    print("Linux x86-64 node #115", TARGET)
    print("Capstone", capstone.__version__)
    print(len(spans), "source-backed FDEs,", sum(s["size"] for s in spans.values()), "bytes")
    print(len(calls), "direct edges checked against source fields and shifted-destination controls")
    print("Two Storage ingress calls, seven RELATIVE bindings, five adjacent slot negatives")
    print("3 x 65 signed relative table entries, 8 codec strings, 4 shifted LZ4 arms rejected")
    print("Two equal native outputs, baseline rejection, 11 focused / 201 full and 9360 vector checks in logs")
    print("records.json", digest(out.encode()))


if __name__ == "__main__":
    main()
