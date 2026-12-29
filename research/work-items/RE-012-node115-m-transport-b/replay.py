"""Rebuild the net_utils caller-site graph, without running either image."""
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

packet = Path("research/work-items/RE-012-node115-m-transport-b")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Semantic hypotheses from static inspection. No target bytes used by the build.
sites = {
    "async_sleep_retry": [(30,44),(32,38),(41,62)],
    "tcp/tcp_stream": [(33,60),(45,80),(50,73),(60,82)],
    "tcp/tcp_listener": [(11,57),(17,67)],
    "tcp/read": [(19,110),(24,77),(35,13),(51,47)],
    "tcp/write": [(11,17),(15,120),(25,98),(34,17),(54,13)],
    "channel": [(97,47),(117,30)],
    "ip_semaphore": [(28,35),(37,51)],
    "tcp/traffic_recorder": [(64,47)],
    "tcp/lz4_stats": [(68,18),(80,42)],
    "rw_lock": [(110,14),(125,37),(130,37)],
    "rate_limiter": [(131,20)],
    "tcp/tcp_client": [(25,70),(41,21),(45,84),(50,115),(55,13),(73,20),(83,20)],
}


def build(tmp):
    modules = []
    names = {}
    for i, (stem, positions) in enumerate(sites.items()):
        path = f"net_utils/src/{stem}.rs"
        modules.append(f'#[path="{path}"] mod m{i};')
        lines = []
        for line, col in positions:
            name = f"site_{i}_{line}"
            names[name] = path, line, col
            lines += [""] * (line - 2 - len(lines))
            lines.append(f"#[no_mangle] pub static {name}: &core::panic::Location<'static> =")
            lines.append(" " * (col - 1) + "core::panic::Location::caller();")
        (tmp/path).parent.mkdir(parents=True, exist_ok=True)
        (tmp/path).write_text("\n".join(lines), encoding="utf-8")
    (tmp/"lib.rs").write_text("\n".join(modules), encoding="utf-8")
    rust = ["rustc", "+1.95.0"]
    subprocess.run(rust + ["--edition=2021", "--crate-type=lib", "--emit=obj",
                           "-Cpanic=abort", "-Crelocation-model=pic", "-O", "lib.rs"],
                   cwd=tmp, check=True)
    root = subprocess.check_output(rust + ["--print", "sysroot"], text=True).strip()
    ld = root + "/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([ld, "-flavor", "gnu", "-shared", "lib.o", "-o", "sites.so"],
                   cwd=tmp, check=True)
    return names


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(elf, name):
    sec = elf.get_section_by_name(name)
    return sec["sh_addr"], sec.data()


def at(sec, address, size):
    start, data = sec
    i = address - start
    require(0 <= i <= len(data)-size, hex(address))
    return data[i:i+size]


def relas(elf):
    return {a: (info, dest) for a, info, dest in struct.iter_unpack(
        "<QQq", section(elf, ".rela.dyn")[1])}


def references(elf, addresses):
    base, code = section(elf, ".text")
    with open("work/index/node-115-fde.tsv") as f:
        next(f)
        ranges = [tuple(int(x, 16) for x in row.split()[:2]) for row in f]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    result = {}
    # Prefilter only. Require decoding from the FDE start up to this instruction.
    for m in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", code):
        i = m.start()
        pc = base+i
        dest = pc+7+struct.unpack_from("<i", code, i+3)[0]
        if dest not in addresses or dest in result:
            continue
        lo, hi = ranges[bisect.bisect_right(ranges, (pc, 1 << 64))-1]
        if lo <= pc and pc+7 <= hi:
            for addr, size, op, args in md.disasm_lite(code[lo-base:i+7], lo):
                if addr == pc and size == 7 and op == "lea" and "rip" in args:
                    result[dest] = [hex(lo), hex(hi), hex(pc), code[i:i+7].hex(), args]
    require(result.keys() == addresses, sorted(map(hex, addresses-result.keys())))
    return result


def compare(tmp):
    names = build(tmp)
    with (tmp/"lib.o").open("rb") as f:
        obj = ELFFile(f)
        inputs = [s.data() for s in obj.iter_sections()
                  if s.name.startswith(".data.rel.ro.") and s["sh_size"] == 24]
    with (tmp/"sites.so").open("rb") as f:
        linked = ELFFile(f)
        lr = relas(linked)
        ld = section(linked, ".data.rel.ro")
        ls = section(linked, ".rodata")
        symbols = {s.name: s["st_value"] for s in linked.get_section_by_name(
            ".dynsym").iter_symbols() if s.name in names}
    require(len(inputs) == len(symbols) == 36 and len(lr) == 72, "build shape")
    source = {}
    paths = {}
    for name, (path, line, col) in names.items():
        sym = symbols[name]
        kind, loc = lr[sym]
        typ, ptr = lr[loc]
        body = at(ld, loc, 24)
        zero, n, l, c = struct.unpack("<QQII", body)
        string = at(ls, ptr, n+1)
        require((kind, typ, zero, l, c) == (8, 8, 0, line, col)
                and body in inputs and string == path.encode()+b"\0", name)
        paths[ptr] = string
        source[string, l, c] = (sym, loc, ptr, body)
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == digest, "target SHA")
        elf = ELFFile(f)
        td = section(elf, ".data.rel.ro")
        ts = section(elf, ".rodata")
        tr = relas(elf)
        mapping = {}
        for ptr, string in paths.items():
            require(ts[1].count(string) == 1, string)
            mapping[ptr] = ts[0]+ts[1].index(string)
        targets = sorted(a for a, (k, t) in tr.items() if t in mapping.values())
        require(len(targets) == 68 and len(mapping) == 12, "family")
        refs = references(elf, set(targets))

    blob = bytearray()
    windows, records = [], []
    offsets = {}

    def emit(a, linked_va, data, sec, label, rel=None):
        if linked_va not in offsets:
            offsets[linked_va] = len(blob)
            blob.extend(data)
        raw = at(td if rel else ts, a, len(data))
        require(raw == data, hex(a))
        windows.append(dict(id=f"node115-net-utils-site-{a:x}", target="node115",
            component="transport", label=label, section=sec, address=a, size=len(data),
            target_body_sha256=sha(raw), source=dict(path=str(packet/"linked.bin"),
            encoding="binary", offset=offsets[linked_va], length=len(data), body_sha256=sha(data)),
            source_kind="rustc 1.95.0 Location::caller, rust-lld shared ELF",
            boundary_basis=("Whole 24-byte input section and RIP LEA to its start" if rel else
                            "Complete SHF_STRINGS entry including NUL, Location length plus one"),
            evidence=str(packet/"records.json"), relocations=rel))

    for p, s in paths.items():
        emit(mapping[p], p, s, ".rodata", s[:-1].decode())
    used = set()
    for a in targets:
        k, t = tr[a]
        raw = at(td, a, 24)
        _, n, line, col = struct.unpack("<QQII", raw)
        key = at(ts, t, n+1), line, col
        sym, loc, ptr, body = source[key]
        used.add(key)
        require(not any(a+i in tr for i in range(1, 24)), "interior relocation")

        def match(data, relocation, string):
            return (body == data and relocation == (8, mapping[ptr])
                    and string == paths[ptr])

        require(match(raw, tr[a], key[0]), hex(a))
        neighbor = a+24 if a+24 in targets else a-24
        other = min((x for x in mapping.values() if x != t), key=lambda x: abs(t-x))
        bad = bytearray(raw)
        bad[16] ^= 1
        changed = bytearray(key[0])
        changed[-2] ^= 1
        controls = [
            match(at(td, neighbor, 24), tr.get(neighbor), key[0]),
            match(raw, (8, other), at(ts, other, n+1)),
            match(raw, (8, t+1), key[0]),
            match(raw, (1, t), key[0]),
            match(bad, tr[a], key[0]),
            match(raw, tr[a], changed)]
        require(not any(controls), (a, controls))
        emit(a, loc, body, ".data.rel.ro", f"{key[0][:-1].decode()}:{line}:{col} ({a:#x})",
             dict(path=str(packet/"records.json"), pointer=["records", len(records), "relocations"]))
        records.append(dict(address=hex(a), raw=raw.hex(), linked=list(map(hex,(sym,loc,ptr))),
            xref=refs[a], adjacent=hex(neighbor), wrong_path=hex(other), accepted=controls,
            relocations=[dict(offset=0, width=8, kind=k, addend=t)]))
    require(used == source.keys(), "unmatched build")
    return {"linked.bin": bytes(blob),
            "records.json": json.dumps(dict(target=digest, records=records),indent=1).encode()+b"\n",
            "candidates.json": json.dumps(dict(schema_version=1, windows=[], data_windows=windows),
                                         indent=1).encode()+b"\n"}


with tempfile.TemporaryDirectory(dir="work") as folder:
    for filename, data in compare(Path(folder)).items():
        if sys.argv[1:] == ["--record"]:
            (packet/filename).write_bytes(data)
        else:
            require((packet/filename).read_bytes() == data, filename)
        print(filename, len(data), sha(data))
print("RE-012 #3911", digest, "36 distinct sites, 68 matches, 12 paths, 408 controls rejected")
