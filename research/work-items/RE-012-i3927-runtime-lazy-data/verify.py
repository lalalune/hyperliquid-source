"""RE-012 #3927. Compare runtime lazy cells, their initialization table and string slices."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

ROOT = HERE.parents[2]
SHARD = ROOT / "research/data-windows/fp-node-runtime-lazy-data.json"
VT = runpy.run_path(str(HERE.parent / "RE-012-i3927-debug-vtables/verify.py"))
from unwind_compare_115 import SHA256, load_target, require
import byte_progress as bp

# Separate target placement from the object compiler. The loader writes these
# addresses, while the on-disk RELATIVE fields must still match the object.
TEXT = {
    "CACHE": (0x649DBF8, [0x918890]),
    "DIRECTORY": (0x649DCA0, [0x9188E2]),
    "CONFIGURATION_ERROR": (0x649F968, [0x91995C]),
    "INDEXED_FIELDS": (0x64B0998, [0x935F89, 0x935F9A]),
    "METADATA": (0x64B6818, [0x9383C5]),
    "REPLICA_CMDS": (0x64B6828, [0x9383D2]),
}
CELLS = {
    "SETTINGS": (0x64F0210, 448, "read_settings", 0x1568B20, 600),
    "PRIVATE_TO_PUBLIC": (0x64FDF90, 24, "translation_pairs", 0x5B09CE0, 175),
}
VTABLE = 0x64BCA30
METHODS = [0x5B09BF0, 0x5B08120]
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes"]


def build():
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        subprocess.run([*FLAGS, "probe.rs", "-o", str(obj)], cwd=HERE, check=True)
        return VT["EXTRACT"]["parse"](str(obj))


def read(image, section, address, size):
    start = image._offset(section, address)
    require(image._offset(section, address + size - 1) == start + size - 1, section)
    return image.data[start:start + size]


def function(image, addr, size):
    require(image.fdes[addr]["end"] == addr + size, f"FDE {addr:#x}")
    return image.body(addr, size)


def readers(image, dyn):
    # Offsets are displacement fields in complete FDEs, not instruction starts.
    got = 0x64E0B40
    sizes = 0x457900
    sites = {
        0x15A20A0: {685: got, 3675: got, 4203: got, 721: 0x6400200,
                    3701: 0x6400200, 4229: 0x6400200, 731: sizes, 3711: sizes, 4239: sizes},
        0x50D96C0: {369: got, 398: 0x64A2048, 408: sizes},
        0x4E4CBB0: {303: 0x649DCA0, 750: 0x649DBF8},
        0x4EC71B0: {151: 0x649DBF8, 774: 0x649DCA0, 1561: 0x649DBF8},
        0x4FACA70: {485: 0x649F968, 587: 0x649F968},
        0x595AFF0: {19: 0x64B6818},
        0x595B1A0: {58: 0x64B6828},
        0x50DA0E0: {762: 0x64B0998},
        0x57C3920: {25: 0x64B0998},
    }
    for start, extra in [(0x4D566F0, 0), (0x4D56A00, 12)]:
        sites[start] = {66: 0x64FDFA8, 81: 0x64FDFA0, 93: 0x64FDF98,
                        689+extra: 0x64FDF90, 710+extra: 0x64FDFA8,
                        717+extra: VTABLE, 741+extra: 0x64DF9F0, 751+extra: 0x64FDFA0}
    require(dyn[got] == (8, 0x64F0210) and dyn[0x64DF9F0] == (8, 0x5C87D50), "GOT")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    parents = {}
    for start, fields in sites.items():
        code = image.body(start, image.fdes[start]["end"] - start)
        instructions = list(md.disasm(code, start))
        found = []
        for i, ins in enumerate(instructions):
            pos = ins.address - start + ins.disp_offset
            if pos not in fields or ins.disp_size != 4:
                continue
            require(any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP
                        for o in ins.operands), "RIP memory")
            dest = ins.address + ins.size + ins.disp
            require(dest == fields[pos], f"reader {start:#x}+{pos}")
            if dest == got:
                require(instructions[i+1].disp == 448, "settings state")
            if dest == 0x64B0998:
                call = next(x for x in instructions[i+1:] if x.mnemonic == "call")
                prev = instructions[instructions.index(call)-1]
                require((prev.mnemonic, prev.op_str, call.op_str) ==
                        ("mov", "r9d, 2", "0x4d51ec0"), "indexed field count")
            found.append([pos, ins.mnemonic, dest])
        require(len(fields) == len(found), f"missing reader {start:#x} {found}")
        parents[hex(start)] = dict(size=len(code), sha256=sha256(code).hexdigest(), fields=found)
    return parents


def url_tables(image, dyn):
    labels = ["dummy-url", "dummy-url", "https://binaries.hyperliquid-testnet.xyz",
              "https://binaries.hyperliquid.xyz"]
    pointers = [0x4683D5, 0x4683D5, 0x4683DE, 0x457E20]
    sizes = struct.unpack("<4Q", read(image, ".rodata", 0x457900, 32))
    for base in (0x6400200, 0x64A2048):
        for i, (addr, size) in enumerate(zip(pointers, sizes, strict=True)):
            require(dyn[base+8*i] == (8, addr), "URL slot")
            require(read(image, ".rodata", addr, size) == labels[i].encode(), "URL length or order")
    return dict(pointers=pointers, lengths=sizes, labels=labels, registered=False)


def literal(obj, sym, add, size, image, addr):
    idx, off = VT["section_at"](obj, sym, add)
    value = obj["data"][idx][off:off+size]
    require(obj["names"][idx].startswith(".rodata") and len(value) == size, "literal extent")
    require(read(image, ".rodata", addr, size) == value, f"literal {addr:#x}")
    return value.decode()


def method(obj, index, image, dyn, address):
    body = obj["data"][index]
    target = function(image, address, 78)
    rows = obj["relocations"][index]
    require(len(body) == 78 and [(o, k, a) for o, k, _, a in rows] ==
            [(62, 2, -4), (68, 9, -4), (74, 9, -4)], "Once method")
    comp = bp.compare(body, target, VT["fields"](rows))
    require(comp["relocation_qualified"], "method instructions")
    destinations = [VT["displacement"](target, address, r[0]) for r in rows]
    require(destinations == [0x64BCA58, 0x64DF830, 0x64DFFD0], "method fields")
    functions = [0x1680C10, 0x5C9D1A0]
    for row, slot, dest, role in zip(rows[1:], destinations[1:], functions,
                                     ["unwrap_failed", "panic_poisoned"], strict=True):
        require(role in obj["symbols"][row[2]][0] and dyn[slot] == (8, dest), "panic slot")
        require(dest in image.fdes, "panic destination")
    loc, off = VT["section_at"](obj, rows[0][2], 0)
    raw = obj["data"][loc]
    require(off == 0 and len(raw) == 24 and raw == read(image, ".data.rel.ro", destinations[0], 24),
            "panic location bytes")
    (pos, kind, sym, add), = obj["relocations"][loc]
    require((pos, kind) == (0, 1) and dyn[destinations[0]] == (8, 0x44E31F), "location slot")
    _, size, line, column = struct.unpack("<QQII", raw)
    path = literal(obj, sym, add, size, image, 0x44E31F)
    return dict(address=address, section=obj["names"][index], compiled=body.hex(),
                target_sha256=sha256(target).hexdigest(), comparison=comp, fields=destinations,
                panic_functions=functions, location=[path, line, column])


def collect(obj, image, dyn):
    rows, methods = [], []

    def add_record(name, address, section, idx, size, slots):
        body = obj["data"][idx]
        require(len(body) == size, f"{name} extent")
        relocs = obj["relocations"][idx]
        require([(p, k) for p, k, _, _ in relocs] == [(pos, 1) for pos in slots], name)
        fields = [dict(offset=p, kind=8, addend=addr, width=8) for p, addr in slots.items()]
        target = read(image, section, address, size)
        comp = bp.compare_data(body, target, fields, dyn, address)
        require(comp["raw_equal"] and comp["relocation_qualified"], name)
        row = dict(name=name, address=address, section=section, body=body.hex(),
                   relocations=fields, comparison=comp)
        rows.append(row)
        return row, relocs

    for name, (address, pointers) in TEXT.items():
        idx = obj["names"].index(".data.rel.ro." + name)
        slots = {16*i: p for i, p in enumerate(pointers)}
        row, fields = add_record(name, address, ".data.rel.ro", idx, 16*len(slots), slots)
        row["strings"] = []
        for pos, _, sym, add in fields:
            size, = struct.unpack_from("<Q", obj["data"][idx], pos+8)
            row["strings"].append(literal(obj, sym, add, size, image, slots[pos]))

    for name, (address, size, symbol, init, extent) in CELLS.items():
        idx = obj["names"].index(".data." + name)
        row, fields = add_record(name, address, ".data", idx, size+8, {0: init})
        _, _, sym, add = fields[0]
        require(add == 0 and obj["symbols"][sym][0] == symbol, "initializer")
        require(struct.unpack_from("<Q", obj["data"][idx], size) == (3,), "lazy state")
        row["initializer"] = dict(symbol=symbol, size=extent,
                                  target_sha256=sha256(function(image, init, extent)).hexdigest())

    # Resolve the table through the LazyLock::force caller in the same object.
    force = obj["names"].index(".text.translations")
    rel = obj["relocations"][force]
    require([r[:2] for r in rel] == [(7, 9), (21, 9), (52, 2), (59, 2), (75, 9), (82, 9)],
            "translations relocations")
    require(all(obj["symbols"][rel[j][2]][0] == "PRIVATE_TO_PUBLIC" for j in (0, 1, 5)),
            "force receiver")
    idx, off = VT["section_at"](obj, rel[2][2], rel[2][3]+4)
    require(off == 0 and obj["names"][idx].startswith(".data.rel.ro."), "Once table")
    row, fields = add_record("ONCE", VTABLE, ".data.rel.ro", idx, 40, {24: METHODS[0], 32: METHODS[1]})
    require(struct.unpack("<5Q", obj["data"][idx]) == (0, 8, 8, 0, 0), "Once header")
    for (_, _, sym, add), address in zip(fields, METHODS, strict=True):
        index, off = VT["section_at"](obj, sym, add)
        require(off == 0 and obj["names"][index].startswith(".text."), "method placement")
        methods.append(method(obj, index, image, dyn, address))
    return sorted(rows, key=lambda r: r["address"]), methods


def register(rows):
    data, windows = bytearray(), []
    for i, row in enumerate(rows):
        addr = row["address"]
        body = bytes.fromhex(row["body"])
        require(addr % 8 == 0 and (not windows or addr >= windows[-1]["address"] + windows[-1]["size"]),
                "alignment or overlap")
        digest = sha256(body).hexdigest()
        evidence = str((HERE / "records.json").relative_to(ROOT))
        windows.append(dict(
            id=f"node115-runtime-lazy-data-{addr:x}", component="node-runtime", target="node115",
            label=f"Runtime {row['name']} at {addr:#x}", section=row["section"],
            address=addr, size=len(body), target_body_sha256=digest,
            source=dict(path=str((HERE / "objects.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(data), length=len(body), body_sha256=digest),
            source_kind="Rust 1.95.0 object data with #115 loader addends",
            boundary_basis="Complete Rust object section, caller references and dynamic pointer slots",
            evidence=evidence, relocations=dict(path=evidence, pointer=["objects", i, "relocations"])))
        data.extend(body)
    return bytes(data), dict(schema_version=1, windows=[], data_windows=windows)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    dyn = VT["dynamic"](image)
    rows, methods = collect(build(), image, dyn)
    parents = readers(image, dyn)
    urls = url_tables(image, dyn)
    blob, shard = register(rows)
    counts = VT["controls"](rows, dyn)
    doc = dict(target_sha256=SHA256, flags=FLAGS, source_sha256=sha256((HERE/"probe.rs").read_bytes()).hexdigest(),
               parents=parents, objects=rows, methods=methods, url_tables=urls, controls=counts)
    for path, data in [(HERE/"records.json", doc), (HERE/"objects.bin", blob), (SHARD, shard)]:
        raw = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, path.name)
    print("RE-012 #3927 offline Linux x86-64 #115", SHA256)
    print(subprocess.check_output(FLAGS[:2] + ["-V"], text=True).strip(), "capstone", capstone.__version__)
    for row in rows:
        print(hex(row["address"]), row["name"], len(row["body"])//2,
              [(s["offset"], hex(s["addend"])) for s in row["relocations"]])
    for m in methods:
        print(hex(m["address"]), m["comparison"], m["location"])
    print(len(rows), "objects", len(blob), "raw-equal bytes", len(parents), "readers",
          sum(len(r["fields"]) for r in parents.values()), "fields")
    print("Two pointer-only URL tables checked without coverage credit", urls["lengths"])
    print("Rejected mutations", counts)


if __name__ == "__main__":
    main()
