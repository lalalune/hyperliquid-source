"""Offline #115 RocksDB iterator placement and exception edge replay."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
WAVE = ITEMS / "RE-002-node115-rust-vendor-wave5-census"
READS = ITEMS / "RE-009-node115-native-block-reads"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE, DROP = 0x2a0da50, 0x2437f20
LOCATION, PLT = 0x64301c0, 0x63f0a50
# Reviewed placement hypotheses. Never obtain a displacement from target text.
SLOTS = {
    "rocksdb_readoptions_create": 0x64e61a0,
    "rocksdb_create_iterator": 0x64e5bb8,
    "rocksdb_iter_seek_to_last": 0x64e5b98,
    "rocksdb_iter_seek_to_first": 0x64e5ba0,
    "rocksdb_iter_seek_for_prev": 0x64e5ba8,
    "rocksdb_iter_seek": 0x64e5bb0,
    "unwrap_failed": 0x64df830,
    "panic_in_cleanup": 0x64df4c0,
    "rocksdb_readoptions_destroy": 0x64e5b88,
    "_rjem_sdallocx": 0x64df4a0,
}
NATIVE = list(SLOTS)[:6]
ORDER = NATIVE + ["Location", "unwrap_failed", "drop", "_Unwind_Resume", "panic_in_cleanup"]
DIRECT = {"Location": LOCATION, "drop": DROP, "_Unwind_Resume": PLT}
COORDS = {
    "db": [(629, 60)],
    "db_iterator": [(109, 51)],
    "db_options": [(56, 86), (650, 9), (3065, 13), (3195, 9)],
}
ARCHIVES = [
    "bb6f170a4041d50a0ce04b0d2e14916d6ca863ea2e422689a5b694395d299ffe",
    "6bd13e55d6d7b8cd0ea569161127567cd587676c99f4472f779a0279aa60a7a7",
    "26ec73b20525cb235bad420f911473b69f9fe27cc856c5461bccd7e4af037f43",
    "ddb7af00d2b17dbd07d82c0063e25411959748ff03e8d4f96134c2ff41fce34f",
]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    return json.loads(p.read_text())


def archive_test(folder):
    for minor, digest in enumerate(ARCHIVES, 21):
        data = (folder / f"{minor}.crate").read_bytes()
        check(sha(data) == digest, "archive digest")
        hits = ""
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for name, pairs in COORDS.items():
                path = f"rocksdb-0.{minor}.0/src/{name}.rs"
                lines = archive.extractfile(path).read().splitlines()
                for line, col in pairs:
                    token = b"unwrap()" if len(hits) < 3 else b"assert!("
                    hits += str(int(lines[line-1][col-1:].startswith(token)))
        print(f"rocksdb 0.{minor}.0 {digest} token hits {hits}")
        check(hits == ["111111", "110000", "000000", "000000"][minor-21], "tokens")


def probe():
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        obj = Path(tmp) / "probe.o"
        subprocess.run(rust + ["--crate-type", "lib", "-A", "dead_code", "-O",
                               "--emit=obj", HERE / "iterator.rs", "-o", obj], check=True)
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        text = elf.get_section_by_name(".text.construct")
        rel = elf.get_section_by_name(".rela.text.construct")
        syms = elf.get_section(rel["sh_link"])
        names = [syms.get_symbol(r["r_info_sym"]).name for r in rel.iter_relocations()]
        check(names[:6] == NATIVE, "probe FFI order")
        print("independent probe", text.data_size, "bytes", len(names),
              "fields, native order agrees, panic_in_cleanup",
              any("panic_in_cleanup" in n for n in names))


def locations(data, rel):
    inv = read(ITEMS / "RE-002-node115-vendor-inventory/inventory.json")
    prov = read(ITEMS / "RE-002-build-provenance/provenance-115.json")["facts"]
    record = next(x for x in inv["vendored"] if x["directory"] == "rocksdb")
    fact = next(x for x in prov if x["key"] == "crate.z_vendor_dir"
                and x["value"]["dir"] == "rocksdb")
    prefix = b"z_vendor/rocksdb/"
    check(inv["target"]["sha256"] == SHA and record["version_in_path"] is None
          and fact["value"]["version_in_path"] is None, "version")
    check(data.count(prefix) == fact["evidence"]["occurrences"] == 3
          and data.index(prefix) == int(fact["evidence"]["file_offset"], 16), "paths")
    check(record["source_files"] == [f"src/{n}.rs" for n in COORDS], "inventory")
    for row in prov:
        if row["key"] == "comment" and row["value"].startswith(("rustc version", "Linker: LLD")):
            check(row["value"].encode() in elf.get_section_by_name(".comment").data(), "stamp")
            print(row["value"])
    for name, pairs in COORDS.items():
        path = f'{inv["build_root"]}/z_vendor/rocksdb/src/{name}.rs'.encode()
        va = data.index(path)
        seen = []
        for slot, addr in rel.items():
            if addr == va:
                size, line, col = struct.unpack("<QII", at(".data.rel.ro", slot+8, 16))
                check(size == len(path), "path length")
                seen.append((line, col))
                print(name, hex(slot), line, col)
                if slot == LOCATION:
                    check(name == "db_iterator" and (line, col) == (109, 51), "panic site")
        check(sorted(seen) == pairs * (3 if name == "db_iterator" else 1), "Locations")
    check(LOCATION in rel, "missing panic site")
    lock = tomllib.loads((WAVE / "w5_nested_collections_2/Cargo.lock").read_text())
    pins = {p["name"]: p for p in lock["package"] if p["name"] in ("rocksdb", "librocksdb-sys")}
    check(pins["rocksdb"]["checksum"] == ARCHIVES[0], "harness checksum")
    for p in pins.values():
        print("wave5 lock", p["name"], p["version"], p["checksum"])


def at(section, va, size):
    sec = elf.get_section_by_name(section)
    delta = va - sec["sh_addr"]
    check(0 <= delta <= sec.data_size - size, section)
    pos = sec["sh_offset"] + delta
    return data[pos:pos+size]


def fde(addr, cie, base, size):
    rec = at(".eh_frame", addr, 21)
    length, back, disp, span = struct.unpack_from("<IIiI", rec)
    check(length >= 16 and addr+4-back == cie and addr+8+disp == base
          and span == size, "FDE")
    header = at(".eh_frame", cie, 26)
    check(header[4:9] == bytes(4)+b"\1", "CIE")
    if base == DROP:
        check(header[9:17] == b"zR\0\1\x78\x10\1\x1b", "drop encoding")
        return
    check(header[9:19] == b"zPLR\0\1\x78\x10\7\x9b" and header[23:25] == b"\x1b\x1b"
          and rec[16] == 4, "LSDA encoding")
    lsda = addr + 17 + struct.unpack_from("<i", rec, 17)[0]
    check(lsda == 0x24ee7c, "LSDA pointer")
    return at(".gcc_except_table", lsda, 22)


def exception_edges(raw):
    check(raw[:5] == bytes.fromhex("ff9b150111"), "call site header")
    stream = iter(raw[5:])
    def uleb():
        value = shift = 0
        for b in stream:
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7
        raise ValueError("truncated ULEB")
    rows = [tuple(uleb() for _ in range(4)) for _ in range(3)]
    check(list(stream) == [] and rows == [(196, 13, 211, 0), (214, 10, 232, 1),
                                          (224, 14, 0, 0)], "exception edge")
    print("LSDA +start,length,+pad,action", rows)


def destinations(rel):
    targets = {}
    for packet in ("rocksdb-snappy-source-link", "rocksdb-snappy-text-tail",
                   "jemalloc-source-link", "sysroot-call-link"):
        report = read(ITEMS / ("RE-002-node115-" + packet) / "linked-comparison.json")
        check(report["target_sha256"] == SHA, "link input")
        for row in report["records"]:
            if packet == "sysroot-call-link":
                names = [n for n in ("unwrap_failed", "panic_in_cleanup")
                         if row["source_symbol"].endswith(n)]
                if not names:
                    continue
                start = int(row["id"].split("-")[-1], 16)
                size = row["length"]
            else:
                names = [b["symbol"] for b in row["builds"] if b["symbol"] in SLOTS]
                start = row["start"]
                size = row["end"] - start
            for n in names:
                check(sha(at(".text", start, size)) == row["sha256"], n)
                targets.setdefault(n, set()).add(start)
    for n, slot in SLOTS.items():
        check(targets[n] == {rel[slot]}, "wrong GOT target " + n)
    stub = at(".plt", PLT, 6)
    check(stub[:2] == b"\xff\x25", "PLT")
    slot = PLT + 6 + struct.unpack_from("<i", stub, 2)[0]
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    check([symbols.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
           if r["r_offset"] == slot and r["r_info_type"] == 7] == ["_Unwind_Resume"], "PLT import")


def link(base, record, source, names):
    target = at(".text", base, record["end"] - base)
    check(record["start"] == base and sha(source) == record["source_body_sha256"]
          and sha(target) == record["target_body_sha256"], "body hashes")
    buf = bytearray(source)
    for field, name in zip(record["relocations"], names, strict=True):
        off = field["offset"]
        kind = 9 if name in SLOTS else 2 if name == "Location" else 4
        check(field["kind"] == kind and field.get("width", 4) == 4 and field["addend"] == -4
              and buf[off:off+4] == bytes(4), "RELA")
        dest = SLOTS[name] if kind == 9 else DIRECT[name]
        struct.pack_into("<i", buf, off, dest - 4 - (base + off))
        suffix = f" {rel[dest]:#x}" if kind == 9 else ""
        print(f"+{off:3} type={kind} {name} {dest:#x}{suffix}")
    check(buf == target, "linked mismatch")
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(target, base))
    starts = {i.address for i in ins}
    check(sum(i.size for i in ins) == len(target), "decode")
    for i in ins:
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            check(int(i.op_str, 16) in starts, "branch")
    if base == BASE:
        check([i.address-base for i in ins if i.mnemonic == "call"] ==
              [32, 48, 94, 107, 136, 149, 203, 219, 227, 232], "calls")
        check({base+211, base+232} <= starts, "landing pads")
    equal = sum(a == b for a, b in zip(source, target, strict=True))
    print(hex(base), len(ins), "instructions", equal, "raw", len(buf), "linked", sha(buf))


def reject(fn, value, expected):
    try:
        fn(value)
    except ValueError as err:
        check(str(err) == expected, "unexpected rejection")
        print("rejected", err)
        return
    raise ValueError("control accepted")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        archive_test(Path(sys.argv[1]))
        sys.exit()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    print("RE-002 #3929 #115", SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    elf = ELFFile(io.BytesIO(data))
    rela = elf.get_section_by_name(".rela.dyn").data()
    rel = {a: c for a, b, c in struct.iter_unpack("<QQq", rela) if b == 8}
    locations(data, rel)
    probe()
    lsda = fde(0x116989c, 0x103d604, BASE, 238)
    fde(0xd0efec, 0xca6ed8, DROP, 93)
    exception_edges(lsda)
    destinations(rel)
    for folder, report, blob, base, size, names in [
        (WAVE, "census.json", "bodies.bin", BASE, 238, ORDER),
        (READS, "records.json", "rebuilt.hex", DROP, 93,
         ["rocksdb_readoptions_destroy", "_rjem_sdallocx", "_rjem_sdallocx"]),
    ]:
        row, = [r for r in read(folder / report)["records"] if r["start"] == base]
        content = (folder / blob).read_bytes()
        if blob.endswith(".hex"):
            content = bytes.fromhex(content.decode())
        pos = row["source_offset"]
        link(base, row, content[pos:pos+size], names)
    corrupt = bytearray(lsda)
    corrupt[8] ^= 1
    reject(exception_edges, corrupt, "exception edge")
    bad = bytearray(rela)
    index, = [i for i, r in enumerate(struct.iter_unpack("<QQq", bad)) if r[0] == 0x64e5b98]
    struct.pack_into("<q", bad, index*24+16, rel[0x64e5ba0])
    reject(destinations, {a: c for a, b, c in struct.iter_unpack("<QQq", bad) if b == 8},
           "wrong GOT target rocksdb_iter_seek_to_last")
