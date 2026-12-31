#!/usr/bin/env python3
"""Check the RE-012 dec25 wave 4 windows of node #115 (issue #3927).

  verify.py              committed bodies against the captured ELF
  verify.py --self-test  the same plus the corruption controls
  verify.py --rebuild    two offline builds, each with an empty CARGO_HOME, must give the committed bodies
  verify.py --write      rebuild, then write bodies.bin and records.json

Both ELF files are parsed and never executed. Relocation fields stay zero in bodies.bin; their #115
destinations are decoded from the target, listed in records.json and checked for kind and consistency.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import unwind_compare_115  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "node-runtime-dec25-wave4"
RUSTFLAGS = ("-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Clink-arg=-Wl,--emit-relocs "
             "-Clink-arg=-Wl,--no-relax")
GOT = (9, 41, 42)
TLS = 22  # R_X86_64_GOTTPOFF
TPOFF = 23  # R_X86_64_TPOFF32
# key, compiled symbol, size, (component, dependency tag), label, starts, (codegen units, features)
SPEC = [
    ("check-reachability", r"^_ZN4node7hl_node18check_reachability28_", 4692, ("node-runtime", None),
     "node/src/hl_node.rs: reachability check future poll", (0x2AE6D70, 0x2CB2570), (16, "")),
]
UNITS = ((16, ""),)  # The unit count is in harness/Cargo.toml.
# Jump tables: relocation field that loads the table -> number of 32-bit cases.
TABLES = {"check-reachability": {0x2B: 4}}
KNOWN = {
    "_RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner": 0x141E3A0,
    "_ZN77_$LT$chrono..naive..datetime..NaiveDateTime$u20$as$u20$core..fmt..Display$GT$3fmtE": 0x156D7F0,
    "_ZN6chrono5naive4date9NaiveDate8add_daysE": 0x16290D0,
    "_ZN4base3utc3nowE": 0x1629690,
    "_ZN6chrono5naive4time9NaiveTime22overflowing_add_signedE": 0x162A9A0,
    "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed": 0x1680C10,
    "_RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed": 0x1680C30,
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": 0x1680CAB,
    "_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt": 0x1680E80,
    "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const28panic_const_async_fn_resumed": 0x1681E60,
    "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const34panic_const_async_fn_resumed_panic": 0x1681E80,
    "_RNvXs3_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3imptNtB9_7Display3fmt": 0x16882A0,
    "_RNvXs6_NtNtCsgEmfK2I1SDS_4core3net7ip_addrNtB5_8Ipv4AddrNtNtB9_3fmt7Display3fmt": 0x16885F0,
    "_RNvXs7_NtNtCsgEmfK2I1SDS_4core3fmt5floatdNtB7_7Display3fmt": 0x1688740,
    "_ZN5alloc11collections5btree6search142_$LT$impl$u20$alloc..collections..btree..node..NodeRef$LT$BorrowType$C$K$C$V$C$alloc..collections..btree..node..marker..LeafOrInternal$GT$$GT$11search_treeE": 0x1D66720,
    "_ZN120_$LT$alloc..collections..btree..set..BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$T$GT$$GT$9from_iterE": 0x22BAF90,
    "_ZN90_$LT$alloc..collections..btree..set..BTreeSet$LT$T$C$A$GT$$u20$as$u20$core..fmt..Debug$GT$3fmtE": 0x2337670,
    "_ZN5alloc11collections5btree3map25IntoIter$LT$K$C$V$C$A$GT$10dying_nextE": 0x24415C0,
    "_ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone13clone_subtreeE#1": 0x245E760,
    "_ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone13clone_subtreeE": 0x2460430,
    "_ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone13clone_subtreeE#2": 0x2463400,
    "_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4dropE": 0x246E3A0,
    "_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4dropE#2": 0x246EC30,
    "_ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4dropE#1": 0x246FA80,
    "_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display$GT$3fmtE": 0x24A7C50,
    "_ZN91_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5cloneE": 0x24F6E60,
    "_ZN4node8profiled23ProfiledRwLock$LT$T$GT$3newE": 0x2503A40,
    "_ZN68_$LT$base..limited..Limited$LT$T$GT$$u20$as$u20$core..fmt..Debug$GT$3fmtE#1": 0x25FFC90,
    "_ZN68_$LT$base..limited..Limited$LT$T$GT$$u20$as$u20$core..fmt..Debug$GT$3fmtE#2": 0x2600590,
    "_ZN70_$LT$base..limited..Limited$LT$T$GT$$u20$as$u20$core..fmt..Display$GT$3fmtE": 0x2600610,
    "_ZN68_$LT$base..limited..Limited$LT$T$GT$$u20$as$u20$core..fmt..Debug$GT$3fmtE": 0x2600810,
    "_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entryE": 0x26DDB50,
    "_ZN4node21file_mod_time_tracker27FileModTimeTracker$LT$T$GT$4loadE": 0x2C7F100,
    "_ZN89_$LT$chrono..format..formatting..DelayedFormat$LT$I$GT$$u20$as$u20$core..fmt..Display$GT$3fmtE": 0x2E41FB0,
    "_ZN9consensus12computed_ipsE": 0x5B2AA70,
    "_ZN9consensus7NodeIps8filteredE": 0x5B2B150,
    "_RNvMs0_NtNtNtNtCsjrHSEGnQ3l9_3std3sys4sync4once5futexNtB5_4Once4call": 0x5C87D50,
    "_RNvNtNtCsjrHSEGnQ3l9_3std2io5stdio6__print": 0x5C9B830,
    "_rjem_sdallocx": 0x635DE30,
    "_Unwind_Resume": 0x63F0A50,
}


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def location(length, line, column):
    """Contents of a panic Location in the file; the pointer is a relocation and stays zero there."""
    return struct.pack("<QQII", 0, length, line, column)


# The source location and constants that the function refers to, and the source path behind the location.
TEXTS = {
    0x6447DE8: location(19, 367, 9),
    0x644E188: location(19, 367, 9),
    0x6447E00: location(19, 376, 9),
    0x644E1A0: location(19, 376, 9),
    0x6447E30: location(19, 375, 24),
    0x644E1D0: location(19, 375, 24),
    0x6447E18: location(19, 376, 35),
    0x644E1B8: location(19, 376, 35),
    0x6447E48: location(19, 359, 85),
    0x644E1E8: location(19, 359, 85),
    0x6447E60: location(19, 398, 13),
    0x644E200: location(19, 398, 13),
    0x4679D0: struct.pack("<iII", 2147473118, 86399, 999999999),
    0x459568: struct.pack("<d", 600.0),
    0x605D38: b'check_reachability_firewall_ips',
    0x60F11D: b'check_reachability_firewall_ips',
    0x605523: b'%Y-%m-%dT%H:%M:%S%.3fZ',
    0x60EB8A: b'%Y-%m-%dT%H:%M:%S%.3fZ',
    0x605D57: b'checking reachability',
    0x60F13C: b'checking reachability',
    0x605D1D: b'failed to load firewall ips',
    0x60F102: b'failed to load firewall ips',
    0x605E30: b'trying',
    0x60F215: b'trying',
    0x605E16: b'all node ips are reachable',
    0x60F1FB: b'all node ips are reachable',
    0x605D6C: b'found unreachable address',
    0x60F151: b'found unreachable address',
    0x605D85: b'\x80\x8c\x00Unreachable peers were found. Do not run validator with current IP until all peers have added it to their firewalls. unreachable addresses: \xc0\x00',
    0x60F16A: b'\x80\x8c\x00Unreachable peers were found. Do not run validator with current IP until all peers have added it to their firewalls. unreachable addresses: \xc0\x00',
    0x4440AC: b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\n @@ [ips: \xc0\x03]\n\n\x00',
    0x439D44: b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\t @@ [ip: \xc0\x03]\n\n\x00',
    0x43BC87: b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\t @@ [ip: \xc0\x10] @ [node_port: \xc0\x03]\n\n\x00',
    0x43460D: b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\x02\n\n\x00',
    0x43F15A: b'\x11timeout 3 nc -zv \xc0\x01 \xc0\x00',
    0x43E047: b'\x19use an abci state within \xc0',
}
PATHS = {
    0x6447DE8: b"node/src/hl_node.rs",
    0x644E188: b"node/src/hl_node.rs",
    0x6447E00: b"node/src/hl_node.rs",
    0x644E1A0: b"node/src/hl_node.rs",
    0x6447E30: b"node/src/hl_node.rs",
    0x644E1D0: b"node/src/hl_node.rs",
    0x6447E18: b"node/src/hl_node.rs",
    0x644E1B8: b"node/src/hl_node.rs",
    0x6447E48: b"node/src/hl_node.rs",
    0x644E1E8: b"node/src/hl_node.rs",
    0x6447E60: b"node/src/hl_node.rs",
    0x644E200: b"node/src/hl_node.rs",
}


def need(ok, msg):
    if not ok:
        raise SystemExit("FAIL: " + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    """Minimal ELF64 little-endian reader."""

    def __init__(self, path):
        self.path, self.b = Path(path), Path(path).read_bytes()
        b = self.b
        need(b[:6] == b"\x7fELF\x02\x01", "not a 64-bit little-endian ELF")
        off, = struct.unpack_from("<Q", b, 0x28)
        size, num, strx = struct.unpack_from("<HHH", b, 0x3A)
        self.rows = [struct.unpack_from("<IIQQQQIIQQ", b, off + i * size) for i in range(num)]
        self.sec = {self.name(self.rows[strx][4] + r[0]): r for r in self.rows}
        self.load = [(r[3], r[5], r[4]) for r in self.rows if r[2] & 2 and r[1] != 8]

    def name(self, at):
        return self.b[at:self.b.index(b"\0", at)].decode()

    def read(self, addr, n):
        for a, z, o in self.load:
            if a <= addr and addr + n <= a + z:
                return self.b[o + addr - a:o + addr - a + n]
        raise SystemExit("FAIL: address %x is not file backed" % addr)

    def rela(self, name):
        r = self.sec[name]
        return struct.iter_unpack("<QQq", self.b[r[4]:r[4] + r[5]])

    def symbols(self):
        s = self.sec[".symtab"]
        st = self.rows[s[6]][4]
        return [(self.name(st + nm), info & 15, shn, val, size)
                for nm, info, _, shn, val, size in struct.iter_unpack("<IBBHQQ", self.b[s[4]:s[4] + s[5]])]

    def objects(self, name, size):
        """The function in the ThinLTO object that went into this link, before any linker rewrite."""
        for path in sorted((self.path.parent / "deps").glob("*.rcgu.o")):
            if path.read_bytes()[:4] != b"\x7fELF":
                continue
            obj = Elf(path)
            for sym, kind, shn, val, length in obj.symbols() if ".symtab" in obj.sec else ():
                if sym == name and kind == 2 and shn and length == size:
                    at = obj.rows[shn][4] + val
                    return obj.b[at:at + size]
        raise SystemExit("FAIL: no object holds " + name)

    def fdes(self):
        """{start: end} of every .eh_frame FDE (pcrel sdata4 pointers)."""
        r = self.sec[".eh_frame"]
        data, base, pos, out = self.b[r[4]:r[4] + r[5]], r[3], 0, {}
        while pos + 4 <= len(data):
            n, = struct.unpack_from("<I", data, pos)
            if n in (0, 0xFFFFFFFF):
                pos += 4
                continue
            if struct.unpack_from("<I", data, pos + 4)[0]:
                rel, size = struct.unpack_from("<iI", data, pos + 8)
                out[base + pos + 8 + rel] = base + pos + 8 + rel + size
            pos += 4 + n
        return out


def build(tmp, units):
    """One offline build with an empty CARGO_HOME."""
    home = Path(tmp) / "home"
    home.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO_PROFILE", "CARGO_ENCODED"))}
    env.update(CARGO_HOME=str(home), RUSTFLAGS=RUSTFLAGS, CARGO_BUILD_JOBS="4")
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", str(PACKET / "harness/Cargo.toml"),
                    "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(Path(tmp) / "t")],
                   check=True, env=env, stderr=subprocess.DEVNULL)
    return Elf(Path(tmp) / "t/x86_64-unknown-linux-gnu/release" / CRATE)


def cases(elf, table, count, start):
    """Branch targets of one jump table as offsets into the function at start."""
    return [table + x - start for x in struct.unpack("<%di" % count, elf.read(table, 4 * count))]


def masked(elf, rel, keys, addr, size):
    """Code at addr with zeroed relocation fields, and the places of the fields."""
    body, at = bytearray(elf.read(addr, size)), []
    for off, info, _ in rel[bisect.bisect_left(keys, addr):bisect.bisect_left(keys, addr + size)]:
        body[off - addr:off - addr + 4] = bytes(4)
        at.append((off - addr, info & 0xFFFFFFFF))
    return bytes(body), tuple(at)


def extract(elf, units):
    """key -> (body with zeroed fields, relocation rows with symbol names, compiled name)."""
    syms = elf.symbols()
    tidx = elf.rows.index(elf.sec[".text"])
    starts = {v: n for n, k, shn, v, z in syms if k == 2 and shn == tidx}
    rel = sorted(elf.rela(".rela.text"))
    keys, out = [r[0] for r in rel], {}
    for key, pat, size, _, _, _, want in SPEC:
        if want != units:
            continue
        hits = [s for s in syms if s[1] == 2 and re.search(pat, s[0]) and s[4] == size]
        need(hits, key + ": no compiled candidate")
        same = {masked(elf, rel, keys, h[3], size) for h in hits}
        need(len(same) == 1, "%s: %d different candidates" % (key, len(same)))
        name, _, _, addr, _ = min(hits)
        body, rows = bytearray(elf.read(addr, size)), []
        for off, info, add in rel[bisect.bisect_left(keys, addr):bisect.bisect_left(keys, addr + size)]:
            kind, sym = info & 0xFFFFFFFF, syms[info >> 32]
            label = sym[0]
            if sym[1] == 3:
                dest = sym[3] + add + 4
                label = starts[dest] if sym[2] == tidx and dest in starts else "section+%x" % (dest - sym[3])
            label = re.sub(r"^(\.L)?anon\.[0-9a-f]{32}", "anon", label)
            if sym[1] != 3 and add > -4:  # A field inside a named static.
                label += "+%x" % (add + 4)
            rows.append(dict(offset=off - addr, kind=kind, addend=-4, symbol=label))
            if off - addr in TABLES.get(key, {}):
                rows[-1]["cases"] = cases(elf, sym[3] + add + 4, TABLES[key][off - addr], addr)
            if kind == TPOFF:
                rows[-1]["addend"] = add
            if kind == TLS:  # The linker already rewrote this load; take the compiler's own three bytes.
                at = off - addr
                body[at - 3:at] = elf.objects(name, size)[at - 3:at]
                rows[-1]["relaxation"] = "gottpoff-ie-le"
            body[off - addr:off - addr + 4] = bytes(4)
        distinct = {}  # Same path, other type arguments: number the referents that differ only in the hash.
        for r in rows:
            short = re.sub(r"17h[0-9a-f]{16}E|\.llvm\.\d+(?=\+|$)", lambda m: "E" * m[0].startswith("17h"), r["symbol"])
            peers = distinct.setdefault(short, [])
            if r["symbol"] not in peers:
                peers.append(r["symbol"])
            n = peers.index(r["symbol"])
            r["symbol"] = short + ("#%d" % n if n else "")
        out[key] = (bytes(body), rows, re.sub(r"17h[0-9a-f]{16}E$", "E", name))
    return out


def tls_size(elf):
    """Size of the PT_TLS image, rounded up to its alignment."""
    off, = struct.unpack_from("<Q", elf.b, 0x20)
    size, num = struct.unpack_from("<HH", elf.b, 0x36)
    rows = [struct.unpack_from("<IIQQQQQQ", elf.b, off + i * size) for i in range(num)]
    tls, = [r for r in rows if r[0] == 7]
    return -(-tls[6] // tls[7]) * tls[7]


def analyse(bodies, target):
    """Compare every window with its complete #115 FDE and decode every relocation field."""
    fdes = target.fdes()
    plt = target.sec[".plt"]
    rel = {o: a for o, i, a in target.rela(".rela.dyn") if i & 0xFFFFFFFF == 8}
    blob, records = b"", []
    for key, _, size, dep, label, starts, _ in SPEC:
        body, rows, name = bodies[key]
        need(len(body) == size, key + " length")
        for start in starts:
            need(fdes.get(start) == start + size, "%x is not one complete FDE" % start)
            actual = target.read(start, size)
            fields = [dict({k: v for k, v in r.items() if k not in ("symbol", "cases")}, width=4) for r in rows]
            res = byte_progress.compare(body, actual, fields)
            need(res["relocation_qualified"], "%x differs outside relocation fields" % start)
            seen, sites = {}, []
            for r in rows:
                field, = struct.unpack_from("<i", actual, r["offset"])
                if r["kind"] in (TLS, TPOFF):
                    base = field - (r["addend"] if r["kind"] == TPOFF else 0)
                    need(-tls_size(target) <= base <= field < 0, "%x: thread-local offset outside the image" % start)
                    need(seen.setdefault(r["symbol"], base) == base, "%x: one variable, two offsets" % start)
                    sites.append(dict(offset=r["offset"], symbol=r["symbol"], destination="fs%+#x" % base))
                    continue
                dest = start + r["offset"] + 4 + field
                final = rel.get(dest, dest) if r["kind"] in GOT else dest
                if actual[r["offset"] - 1] in (0xE8, 0xE9) and r["kind"] not in GOT:
                    need(final in fdes or plt[3] <= final < plt[3] + plt[5], "%x calls inside a function" % start)
                need(seen.setdefault(r["symbol"], final) == final, "%x: one referent, two destinations" % start)
                whole, _, inside = r["symbol"].partition("+")
                if inside and whole != "section" and r["kind"] not in GOT:
                    base = seen.setdefault(whole, final - int(inside, 16))
                    need(base == final - int(inside, 16), "%x: a static's fields are not together" % start)
                need(KNOWN.get(r["symbol"], final) == final, "%x: %s" % (start, r["symbol"]))
                sites.append(dict(offset=r["offset"], symbol=r["symbol"], destination="%x" % final))
                if "cases" in r:
                    need(cases(target, final, len(r["cases"]), start) == r["cases"], "%x: jump table" % start)
                    sites[-1]["cases"] = r["cases"]
            need(len(set(seen.values())) == len(seen), "%x: two referents, one destination" % start)
            records.append(dict(
                id="node115-nr-dec25-w4-%x" % start, key=key, label="%s (0x%x)" % (label, start),
                component=dep[0], dependency=dep[1], start=start, end=start + size, compiled_symbol=name,
                source_offset=len(blob), length=size, source_body_sha256=sha(body), target_body_sha256=sha(actual),
                raw_equal_bytes=res["raw_equal_bytes"], relocation_bytes=res["relocation_bytes"],
                relocations=fields, sites=sites))
        blob += body
    offs, pos = {}, 0
    for key, _, size, *_ in SPEC:
        offs[key], pos = pos, pos + size
    for r in records:
        r["source_offset"] = offs[r["key"]]
    return blob, records


def texts(records, target):
    """The panic locations and source paths behind the relocation fields of the target."""
    seen = {s["destination"] for r in records for s in r["sites"]}
    for at, text in TEXTS.items():
        need("%x" % at in seen and target.read(at, len(text)) == text, "text at %x" % at)
    for r in target.rela(".rela.dyn"):
        if r[0] in PATHS:
            need(target.read(r[2], len(PATHS[r[0]])) == PATHS[r[0]], "path at %x" % r[0])


def rejected(body, actual, fields):
    try:
        return not byte_progress.compare(body, actual, fields)["relocation_qualified"]
    except (ValueError, KeyError):
        return True


def controls(blob, records, target):
    """One-bit and structural corruptions that must all be rejected."""
    flips = 0
    for r in records:
        body = blob[r["source_offset"]:r["source_offset"] + r["length"]]
        actual, fields = target.read(r["start"], r["length"]), r["relocations"]
        need(not rejected(body, actual, fields), "true window")
        masked = {i for f in fields for i in range(f["offset"], f["offset"] + 4)}
        for i in range(0, len(body)):
            if i not in masked:
                bad = bytearray(body)
                bad[i] ^= 1 << (i % 8)
                need(rejected(bytes(bad), actual, fields), "%x+%x bit flip accepted" % (r["start"], i))
                flips += 1
        moved = [dict(f) for f in fields]
        moved[-1]["offset"] += 4
        kind = [dict(f) for f in fields]
        kind[0]["kind"] = 1
        for what, args in {
            "moved field": (body, actual, moved), "missing field": (body, actual, fields[1:]),
            "unsupported kind": (body, actual, kind), "short body": (body[:-1], actual, fields),
            "shifted start": (body, target.read(r["start"] + 1, r["length"]), fields),
            "repeated field": (body, actual, fields + fields[:1]),
        }.items():
            need(rejected(*args), "%x: %s accepted" % (r["start"], what))
    return dict(one_bit_flips_rejected=flips, structural_controls_rejected=6 * len(records))


def committed():
    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
    blob, pos, out = (PACKET / "bodies.bin").read_bytes(), 0, {}
    for key, _, size, *_ in SPEC:
        r = next(x for x in doc["records"] if x["key"] == key)
        rows = [dict(offset=f["offset"], kind=f["kind"], addend=f["addend"], symbol=s["symbol"],
                     **{k: v for d in (f, s) for k, v in d.items() if k in ("relaxation", "cases")}) for f, s in zip(r["relocations"], r["sites"], strict=True)]
        out[key] = (blob[pos:pos + size], rows, r["compiled_symbol"])
        pos += size
    need(pos == len(blob), "bodies.bin length")
    return doc, out


def unwind(elves, names, records):
    """Verdict of tools/unwind_compare_115.py for each window."""
    out = {}
    units = {s[0]: s[6] for s in SPEC}
    for r in records:
        elf = elves[units[r["key"]]]
        full = next(n for n, k, _, _, z in elf.symbols() if k == 2 and z == r["length"]
                    and re.sub(r"17h[0-9a-f]{16}E$", "E", n) == names[r["key"]])
        run = subprocess.run([sys.executable, str(ROOT / "tools/unwind_compare_115.py"), str(elf.path), full,
                              hex(r["start"])], capture_output=True, text=True, cwd=ROOT)
        out["%x" % r["start"]] = (run.stdout + run.stderr).strip().splitlines()[-1] if run.stdout + run.stderr else "none"
    return out


def main():
    ap = argparse.ArgumentParser()
    for f in ("--self-test", "--rebuild", "--write"):
        ap.add_argument(f, action="store_true")
    a = ap.parse_args()
    need(sha(TARGET.read_bytes()) == TARGET_SHA256, "target digest")
    need("registry+" not in (PACKET / "harness/Cargo.lock").read_text(), "registry entry in Cargo.lock")
    target = Elf(TARGET)
    if a.rebuild or a.write:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = [(tmp + "/%s%d" % (run, units[0]), units) for run in "ab" for units in UNITS]
            with ThreadPoolExecutor(4) as pool:
                elves = list(pool.map(lambda job: build(*job), jobs))
            first = dict(zip(UNITS, elves[:len(UNITS)], strict=True))
            bodies = {k: x for units, elf in first.items() for k, x in extract(elf, units).items()}
            again = {k: x for units, elf in zip(UNITS, elves[len(UNITS):], strict=True) for k, x in extract(elf, units).items()}
            need(again == bodies, "second build differs")
            blob, records = analyse(bodies, target)
            for start, verdict in unwind(first, {k: v[2] for k, v in bodies.items()}, records).items():
                print("unwind", start, verdict)
        print("two offline builds with an empty CARGO_HOME: identical")
        if a.write:
            doc = dict(work_item=PACKET.name, issue=3927, target_sha256=TARGET_SHA256, rustflags=RUSTFLAGS,
                       bodies_sha256=sha(blob), records=records)
            (PACKET / "bodies.bin").write_bytes(blob)
            (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        need(bodies == committed()[1], "fresh build differs from the committed bodies")
    doc, bodies = committed()
    blob, records = analyse(bodies, target)
    need(records == doc["records"] and sha(blob) == doc["bodies_sha256"], "records.json")
    texts(records, target)
    if a.self_test:
        print("controls", json.dumps(controls(blob, records, target)))
    for r in records:
        print("%x %d bytes, %d raw-equal, %d in relocation fields, %s" % (
            r["start"], r["length"], r["raw_equal_bytes"], r["relocation_bytes"], r["key"]))
    print("PASS %d windows, %d bytes" % (len(records), sum(r["length"] for r in records)))


if __name__ == "__main__":
    main()
