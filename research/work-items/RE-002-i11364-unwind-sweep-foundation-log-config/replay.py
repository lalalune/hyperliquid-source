"""RE-001 #3906 / RE-002 #11364. Logger selection and stream path on Linux x86-64 #115."""
import argparse
from hashlib import sha256
from itertools import product
import json
import lzma
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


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
prev = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-entries")/"replay.py"))
lib, uc, shared, require = (prev[k] for k in ("lib", "uc", "shared", "require"))
PATH, BUILDER = 0x15AE430, 0x15A3B90
NAMES = "base peri_base infra live nexus trade nn l1 node peripheral net_utils db evm_rpc".split()
LITERALS = {
    0x466B50: b"infra", 0x466B5A: b"trade",
    0x44A931: b"\xc0\x0a/data/log/\xc0\x06/warn/\xc0\x00",
    0x4449D2: b"\xc0\x0a/data/log/\xc0\x07/error/\xc0\x00",
    0x440E47: b"\xc0\x01/\xc0\x01/\xc0\x00",
    0x468ADF: b"{d(%Y-%m-%d %H:%M:%S.%f)} {l} {f}:{L} >>> {m}{n}",
    0x445923: b"\xc0\x0b_overflow{}\x00",
    0x43893C: b"\x0derr_appender_\xc0\x00",
    0x44F20C: b"\x0ewarn_appender_\xc0\x00",
    0x468B0F: b"assertion failed: !is_live",
    0x43AB16: b"base/src/log/handle.rs",
}
SLOTS = {
    0x64E0918: 0x64F06C0, 0x64E0EF8: 0x153D770, 0x64E0B68: 0x150CE90,
    0x64E0F10: 0x153D710, 0x64E1490: 0x16035E0, 0x63FFBB8: 0x43AB16,
    0x64E1458: 0x47473C0, 0x64E1460: 0x473C130, 0x64E1480: 0x4749AB0,
    0x63FFB78 + 32: 0x15B49E0,
}


def extract(root, glob, marker, addr, label):
    items = []
    for path in sorted(root.glob(glob)):
        data = path.read_bytes()
        if marker.encode() not in data:
            continue
        obj = uc.Object(data)
        for names, sec, off, n in obj.functions():
            for name in names:
                if marker in name:
                    items.append((obj, sec, off, n, name, list(names)))
    return {**lib["record"](addr, label, items), "packet": HERE.name}


def rebuild(root):
    path = extract(root, "log/release/deps/log_path_harness-*.base-*.rcgu.o",
                   "11stream_path17", PATH, "units4")
    probe = extract(root, "build/release/deps/log_config_probe-*.log_config_probe.*.rcgu.o",
                    "9configure17", BUILDER, "probe")
    return dict(target_sha256=uc.SHA256, rows=[path], negative=probe)


def place(row, image):
    ref = next(r for r in json.loads(prev["PRIOR"].read_bytes())["records"] if r["start"] == PATH)
    old = json.loads((HERE.with_name("RE-001-node115-foundation-log-stream-path")/"records.json").read_bytes())
    code = bytearray.fromhex(row["body"])
    require(old["target_sha256"] == uc.SHA256 and old["records"][0]["source_body_sha256"]
            == sha256(code).hexdigest() and row["start"] == PATH and row["model"] == "units4"
            and row["packet"] == HERE.name and "11stream_path17" in row["symbol"], "helper object")
    linked = image.body(PATH, 382)
    operands = lib["references"](lib["decoder"](), linked, PATH)
    fields = {f["offset"]: f for f in ref["fields"]}
    require(list(operands) == list(fields) == [p for p, _ in row["relocations"]], "helper fields")
    for (p, kind), add in zip(row["relocations"], row["addends"], strict=True):
        f = fields[p]
        dest = int(f["destination"], 16)
        require((kind, add, operands[p]) == (f["kind"], f["addend"], dest) and add == -4,
                "operand destination")
        if kind == 9:
            require(image.slots[dest] == f["got_target"], "GOT target")
        else:
            require(dest in LITERALS or dest == 0x43B857 or dest in image.fdes or dest == 0x63F0A50,
                    "text or data reference")
        struct.pack_into("<i", code, p, dest + add - PATH - p)
    require(code == linked, "unmasked placed bytes")
    return {hex(p): hex(v) for p, v in operands.items()}


def sites(image):
    md = lib["decoder"]()
    checked = {}
    for line in (HERE/"sites.txt").read_text().splitlines():
        if line.startswith("#"):
            a = int(line.split()[1], 16)
            body = image.body(a, image.frame(a)["range"])
            ops = {i.address: i for i in md.disasm(body, a)}
            continue
        pc = int(line.split()[0], 16)
        i = ops[pc]
        actual = f"{pc:#x} {i.mnemonic} {i.op_str}".rstrip()
        if "[rip" in i.op_str:
            actual += f" -> {pc+i.size+i.disp:#x}"
        require(line == actual and pc not in checked, f"instruction {pc:#x}")
        checked[pc] = i
    require([i.address for i in checked.values() if i.mnemonic == "call" and i.op_str == hex(PATH)]
            == [0x15A3F5F, 0x15A401E, 0x15A4263, 0x15A431C], "four path calls")
    return len(checked)


def data(image):
    def read(a, n, section=".rodata"):
        offset = image._offset(section, a)
        return image.data[offset:offset+n]

    for address, expected in LITERALS.items():
        require(read(address, len(expected)) == expected, f"literal {address:#x}")
    for slot, expected in SLOTS.items():
        require(image.slots[slot] == hex(expected), f"slot {slot:#x}")
    require(struct.unpack("<QII", read(0x63FFBC0, 16, ".data.rel.ro")) == (22, 109, 25),
            "assertion source location")
    labels = []
    for ptr, sizes in ((0x63FD9B0, 0x466C30), (0x6400220, 0x468E60)):
        lengths = struct.unpack("<13Q", read(sizes, 104))
        addresses = [int(image.slots[ptr+i*8], 16) for i in range(13)]
        names = [read(a, n) for a, n in zip(addresses, lengths)]
        require(names == [s.encode() for s in NAMES], f"labels {ptr:#x}")
        labels.append(dict(table=hex(ptr), lengths=hex(sizes), entries=list(map(hex, addresses))))
    return labels


def matrix(trace):
    lines = iter(trace.decode().splitlines())
    count = files = 0
    for l, live, stdout, d, w, e in product(range(4), range(2), range(2), range(3), range(3), range(3)):
        if live and (w or e):
            continue
        key = f"{l}{live}{stdout}{d}{w}{e}"
        for index, name in enumerate(NAMES):
            paths = []
            for stream, file, explicit in (("warn", w, "out"), ("error", e, "err")):
                if file:
                    path = explicit if file == 2 else ""
                elif d:
                    path = ("custom" if d == 2 else "")+f"/{stream}/20240229"
                elif live and not stdout:
                    group = "trade" if index == 5 else "infra"
                    path = f"root/data/log/{group}/{stream}/20240229"
                else:
                    paths.append("-")
                    continue
                files += 1
                paths.append(f"F:{path}:{path}_overflow{{}}:7")
            expected = (f"{key}|{name}|{l+1}|warn_appender_{name}|{paths[0]}|"
                        f"err_appender_{name}|{paths[1]}|None|Some(Error)")
            require(next(lines, None) == expected, f"decision {key} {name}")
            count += 1
    require(next(lines, None) is None, "trailing records")
    return dict(loggers=count, files=files, consoles=2*count-files, sha256=sha256(trace).hexdigest())


def compare(doc, image, trace):
    require(doc["target_sha256"] == uc.SHA256, "target")
    ledger = shared["check"](doc["rows"], image, {PATH: 382})
    probe = doc["negative"]
    n = image.frame(BUILDER)["range"]
    size = len(bytes.fromhex(probe["body"]))
    require(n == 10617 and probe["start"] == BUILDER and probe["frame"]["range"] == size != n
            and "9configure17" in probe["symbol"], "builder negative")
    return ledger, dict(target_sha256=uc.SHA256, helper=place(doc["rows"][0], image),
                        checked_sites=sites(image), labels=data(image), matrix=matrix(trace),
                        builder=dict(target_bytes=n, probe_bytes=size, equal=False))


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.objects:
        parser.error("--write needs --objects")
    path = HERE/"records.json"
    packed = HERE/"trace.txt.xz"
    doc = rebuild(args.objects) if args.objects else json.loads(path.read_bytes())
    trace = (args.objects/"trace.txt").read_bytes() if args.objects else lzma.decompress(packed.read_bytes())
    ledger, observed = compare(doc, uc.load_target(), trace)
    for file, text in [(path, json.dumps(doc, indent=2)+"\n"), (HERE/"results.tsv", ledger),
                       (HERE/"branches.json", json.dumps(observed, indent=2)+"\n")]:
        if args.write:
            file.write_text(text)
        else:
            require(file.read_text() == text, "replay differs "+file.name)
    if args.write:
        packed.write_bytes(lzma.compress(trace))
    require(lzma.decompress(packed.read_bytes()) == trace, "trace")
    print("node #115", uc.SHA256)
    print("stream_path matches 382 bytes and unwind,", len(observed["helper"]), "placed fields")
    print("checked instructions", observed["checked_sites"], "matrix", observed["matrix"])
    print("builder", observed["builder"])


if __name__ == "__main__":
    main()
