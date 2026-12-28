""" RE-010 #3914: rebuild the three node #115 chain address-set initialisers twice and compare bytes.
Never runs either ELF."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/chain_selectors.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
WINDOWS = [("set1", 0x46e7ff0, 0x46e83b8, [0x7db85a, 0x7db86e, 0x7db882]),
           ("set2", 0x46e83c0, 0x46e8788, [0x7db81e, 0x7db832, 0x7db846]),
           ("set3", 0x46e87c0, 0x46e8b88, [0x7db896, 0x7db8aa, 0x7db8be])]
INSERT, DROP, RESUME, MEMCMP_SLOT, CLEANUP_SLOT, CLEANUP = 0x37090e0, 0x3935f50, 0x63f0a50, 0x64dfb50, 0x64df4c0, 0x1680cab
CALLS = [(0x6b, "insert"), (0x171, "insert"), (0x271, "insert"), (0x381, "insert"), (0x3b6, "drop"), (0x3be, "resume")]
MEMCMP = [0x89, 0x18f, 0x296]
KEYS = [0xd6, 0x1d6, 0x28f]
GOTCALL = 0x3c4


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def dynamic(data, secs):
    names = table(data, secs, ".dynstr")
    syms = [names[n:names.index(0, n)].decode() for n, _, _, _, _, _ in
            struct.iter_unpack("<IBBHQQ", table(data, secs, ".dynsym"))]
    rel, glob = dict(), dict()
    for va, info, val in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 8:
            rel[va] = val
        elif info & 0xffffffff == 6:
            glob[va] = syms[info >> 32]
    return rel, glob


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def dest(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def keys(name):
    src = (HERE / "probe/src/main.rs").read_text()
    n = name[-1]
    out = []
    for j in range(4):
        line, = [l for l in src.splitlines() if l.startswith("const K%s_%d:" % (n, j))]
        out.append(bytes(int(x, 16) for x in line.split("[")[1].split("]")[0].split(", ")))
    return out


def check(body, start, data, secs, name, rodata, syms=None):
    rel, glob = dynamic(data, secs)
    plt = [s for s in secs if s["name"] in (".plt", ".plt.sec")]
    want = keys(name)
    for off, what in CALLS:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == dict(insert=INSERT, drop=DROP, resume=RESUME)[what], "target call")
        elif what == "resume":
            require(any(s["address"] <= d < s["address"] + s["size"] for s in plt), "probe PLT")
        else:
            require(dict(insert="12insert_entry", drop="Drop$GT$4drop")[what] in syms[d][0], "probe call")
    for off in MEMCMP:
        require(body[off - 3:off] == b"\x4c\x8b\x3d", "mov r15, [rip]")
        d = dest(body, start, off)
        require(glob.get(d) == "memcmp" and (syms is not None or d == MEMCMP_SLOT), "memcmp slot")
    for k, off in enumerate(KEYS):
        d = dest(body, start, off)
        require(syms is not None or d == rodata[k], "target key address")
        require(read(data, secs, d, 20) == want[k + 1], "key bytes")
    require(body[GOTCALL - 2:GOTCALL] == b"\xff\x15", "GOT call opcode")
    d = dest(body, start, GOTCALL)
    require(rel.get(d) == CLEANUP and d == CLEANUP_SLOT if syms is None else
            "panic_in_cleanup" in syms[rel[d]][0], "cleanup slot")
    require(body[0x53:0x5b] + body[0x2a:0x32] + body[0x3b:0x3f] == want[0], "first key immediates")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = dict((r["start"], r) for r in eh_frame_records(data, secs)[1])
    out = []
    for name, start, end, rodata in WINDOWS:
        require(fdes[start]["end"] == end, "FDE changed")
        body = read(data, secs, start, end - start)
        check(body, start, data, secs, name, rodata)
        out.append((body, fdes[start]))
    return out


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/chain_ext_probe").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    out = []
    for name, start, end, rodata in WINDOWS:
        (va, (sym, size)), = [(v, x) for v, x in syms.items() if "chain_ext_probe4" + name in x[0]]
        require(size == end - start, "size %d" % size)
        body = read(data, secs, va, size)
        check(body, va, data, secs, name, rodata, syms)
        out.append(body)
    return out


def rows_for(start, rodata):
    rows = [dict(offset=o, width=4, type=4, addend=-4,
                 target_va=hex(dict(insert=INSERT, drop=DROP, resume=RESUME)[w])) for o, w in CALLS]
    rows += [dict(offset=o, width=4, type=42, addend=-4, target_va=hex(MEMCMP_SLOT)) for o in MEMCMP]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v in zip(KEYS, rodata)]
    rows.append(dict(offset=GOTCALL, width=4, type=41, addend=-4, target_va=hex(CLEANUP_SLOT)))
    return sorted(rows, key=lambda r: r["offset"])


def measure(first, captured):
    windows, summary, blob = [], [], b""
    for (name, start, end, rodata), body, (cap, fde) in zip(WINDOWS, first, captured):
        rows = rows_for(start, rodata)
        result = compare(body, cap, rows)
        require(result["relocation_qualified"], "non-relocation difference in " + name)
        rejected = 0
        for off in [0, 0x40, 0x100, 0x200, 0x3c3]:
            bad = bytearray(cap)
            bad[off] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
            rejected += 1
        for k in range(len(rows)):
            if body[rows[k]["offset"]:rows[k]["offset"] + 4] == cap[rows[k]["offset"]:rows[k]["offset"] + 4]:
                continue
            require(not compare(body, cap, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
            rejected += 1
        windows.append(dict(name=name, start=hex(start), end=hex(end), fde=fde, body_offset=len(blob),
                            target_body_sha256=digest(cap), source_body_sha256=digest(body),
                            relocations=rows, comparison=result, rejected_mutations=rejected))
        summary.append([name, result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]])
        blob += body
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, profile=toml[toml.index("[profile.release]"):].strip(), builds=2,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  windows=windows)
    return (json.dumps(report, indent=2) + "\n").encode(), blob, summary


def verify_layout(linked, archived):
    # Only the three recorded link products are accepted. Check every affected
    # rel32 as well as the full byte hashes, without changing either body.
    require(digest(archived) == "d579ccd76d19de7dc7199530de43621706178abe7dfcec7797e7e6045583680a",
            "archived probe drift")
    if linked == archived:
        return
    layout = digest(linked)
    require(layout in (
        "4723ec0848a135cd35cca12b638077f8e8ab3b7ad98aa001be3ff69f6f502b18",
        "09ffa8d927df7dd8870fc969529a108435670f6ada5dbf8176734d5af054469f",
    ), "unrecognized probe layout")
    origin = 0
    for name, start, end, rodata in WINDOWS:
        for field in rows_for(start, rodata):
            off = field["offset"]
            if layout == "09ffa8d927df7dd8870fc969529a108435670f6ada5dbf8176734d5af054469f":
                delta = -3 if off in KEYS else 0
            else:
                delta = -19 if off in KEYS else -16 if off in MEMCMP + [0x3be, GOTCALL] else 0
            require(dest(linked, 0, origin + off) - dest(archived, 0, origin + off) == delta,
                    "unexpected displacement in " + name)
        origin += end - start


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "first")
        second = build(Path(tmp) / "second")
        require(first == second, "build drift")
    report, blob, summary = measure(first, captured)
    if not args.write or (HERE / "body.bin").is_file():
        saved = (HERE / "body.bin").read_bytes()
        verify_layout(blob, saved)
        if blob != saved:
            reports = {
                "4723ec0848a135cd35cca12b638077f8e8ab3b7ad98aa001be3ff69f6f502b18":
                    "d262574b8d9a7f4350153ac7af2a5d1c5a5ea2fb60dcd06a9c61775bf3d3b400",
                "09ffa8d927df7dd8870fc969529a108435670f6ada5dbf8176734d5af054469f":
                    "1a5f6662e1d404ac48e6602223bb0f96c093bb9d878e08167069fb63f5f90b45",
            }
            require(digest(report) == reports[digest(blob)],
                    "linked comparison drift")
            # Recheck the archived candidate independently, including all
            # mutations, and retain its original record and body byte checks.
            bodies = [saved[i:i + 968] for i in range(0, len(saved), 968)]
            report, archived, prior = measure(bodies, captured)
            require(archived == saved and prior == summary, "archived comparison drift")
            print("verified recorded linked layout", digest(blob))
            blob = archived
    for name, value in [("records.json", report), ("body.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
