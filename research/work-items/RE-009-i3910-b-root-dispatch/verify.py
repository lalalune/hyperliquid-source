"""RE-009 #3910. Resolve the 59-slot Rayon zip bridge in both ELF images."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "storage_elf", ROOT / "research/work-items/RE-009-i3910-b-hub-owners/verify.py")
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
require = elf.require
from abci_hash_slots_115 import entry_table

ZIP, BRIDGE = 0x57C3B30, 0x5B37320
TLS, REGISTRY, WORKER = 0x5BBD780, 0x5BBC210, 0x59EE6D0
LOCAL = (4, "FnOnce9call_once", TLS, TLS)
GLOBAL = (9, "registry15global_registry", 0x64E4E70, REGISTRY)
PANIC = (9, "panicking9panic_fmt", 0x64DF6B8, 0x1680E80)
MESSAGE = (2, "anon.", 0x93EBAE, 0x93EBAE)
FIELDS = {
    ZIP: {0x22: LOCAL, 0x38: GLOBAL,
          0x7d: (4, "bridge_producer_consumer6helper", BRIDGE, BRIDGE)},
    BRIDGE: {0x144: LOCAL, 0x168: GLOBAL,
             0x278: (4, "registry9in_worker", WORKER, WORKER),
             0x29c: MESSAGE, 0x2a3: (2, "anon.", 0x64BCC08, 0x64BCC08), 0x2ae: PANIC,
             0x2b5: MESSAGE, 0x2bc: (2, "anon.", 0x64BCBD8, 0x64BCBD8), 0x2c7: PANIC},
}
LOCATIONS = {0x64BCC08: ("src/slice/mod.rs", 984, 40), 0x64BCBD8: ("src/vec.rs", 221, 35)}


def descriptors(node):
    # The target passes dynamic trait objects. Check all slots, including absent drop.
    entries = entry_table(node.data)
    require(len(entries) == 59 and len(set(v for _, v in entries)) == 45, "descriptors")
    slots = []
    for k, (p, v) in enumerate(entries):
        require(p == (k+15 if k else None), "capture index")
        size, align = struct.unpack("<QQ", node.read(v+8, 16))
        drop = node.got.get(v)
        require(drop or node.read(v, 8) == bytes(8), "null drop")
        slots.append(dict(slot=k, pointer_index=p, vtable=hex(v), size=size, align=align,
                          drop=hex(drop) if drop else None,
                          visit=hex(node.got[v+24]), create=hex(node.got[v+32])))
    return slots


def location(image, ptr):
    size, line, col = struct.unpack("<QII", image.read(ptr + 8, 16))
    path = image.read(image.got[ptr], size)
    return dict(file="/".join(path.decode().split("/")[-3:]), line=line, column=col,
                length=size, path_sha256=elf.sha(path))


def check(node, row, source, target, addresses):
    va = row["start"]
    require(node.ends[va] == row["end"] == va + {ZIP: 137, BRIDGE: 715}[va], "extent")
    diff = elf.differences(source, target, FIELDS[va])
    for (off, (kind, token, operand, addr)), f in zip(
            FIELDS[va].items(), row["relocations"], strict=True):
        require((f["offset"], f["type"], f["addend"]) == (off, kind, -4)
                and token in f["symbol"], "relocation")
        require(elf.dest(target, va, off) == operand == f["target_operand"], "target operand")
        require((node.got[operand] if kind == 9 else operand) == addr == f["target_destination"],
                "target binding")
        src_op = elf.dest(source, row["source_va"], off)
        require(src_op == f["source_operand"], "linked operand")
        if kind != 9:
            require(src_op == f["source_destination"], "direct")
        if kind != 2:
            require(addresses[hex(addr)] == f["source_destination"], "callee")
        if addr in LOCATIONS:
            suffix, line, col = LOCATIONS[addr]
            require(location(node, addr) == f["target_location"], "location")
            for loc in (f["source_location"], f["target_location"]):
                require(loc["file"].endswith(suffix) and
                        (loc["line"], loc["column"]) == (line, col), "origin")
            require(f["source_location"]["path_sha256"] != f["target_location"]["path_sha256"],
                    "retain negative path result")
        if addr == MESSAGE[2]:
            require(node.read(addr, 9) == b"mid > len" == f["literal"].encode(), "split panic")
    return diff


def compare(node, path):
    src = elf.Image(path.read_bytes())
    syms = src.elf.get_section_by_name(".symtab")
    rels = list(src.elf.get_section_by_name(".rela.text").iter_relocations())

    def fields(a, n):
        return [(r["r_offset"] - a, r, syms.get_symbol(r["r_info_sym"]))
                for r in rels if a <= r["r_offset"] < a+n]

    callback, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                 and "with_producer" in s.name and "CallbackB" in s.name and "zip" in s.name]
    require(callback["st_size"] == 137, "CallbackB")
    addresses = {hex(ZIP): callback["st_value"]}
    bodies, records = bytearray(), []
    for va in (ZIP, BRIDGE):
        a = addresses[hex(va)]
        n = node.ends[va] - va
        data = src.read(a, n)
        target = node.read(va, n)
        name, = [s.name for s in syms.iter_symbols() if s["st_value"] == a and s["st_size"] == n
                 and s["st_info"]["type"] == "STT_FUNC"]
        refs = []
        for off, r, sym in fields(a, n):
            kind, _, operand, addr = FIELDS[va][off]
            op = elf.dest(data, a, off)
            linked = src.got[op] if kind == 9 else op
            require(linked == sym["st_value"], "linked symbol")
            f = dict(offset=off, type=r["r_info_type"], addend=r["r_addend"], symbol=sym.name,
                     source_operand=op, source_destination=linked,
                     target_operand=operand, target_destination=addr)
            if kind != 2:
                require(addresses.setdefault(hex(addr), linked) == linked, "shared callee")
                require(sym["st_size"] == node.ends[addr] - addr, "callee size")
            elif addr in LOCATIONS:
                f.update(source_location=location(src, op), target_location=location(node, addr))
            else:
                f["literal"] = src.read(op, 9).decode()
            refs.append(f)
        row = dict(start=va, end=va+n, source_va=a, source_offset=len(bodies), symbol=name,
                   source_body_sha256=elf.sha(data), target_body_sha256=elf.sha(target),
                   relocations=refs)
        diff = check(node, row, data, target, addresses)
        row.update(raw_difference_offsets=diff, raw_equal_bytes=n-len(diff))
        records.append(row)
        bodies.extend(data)

    # Only the job callback receives credit. Confirm its callee identities and TLS pair.
    tls = []
    for dest in (TLS, WORKER, REGISTRY, PANIC[3]):
        start = addresses[hex(dest)]
        n = node.ends[dest] - dest
        rr = fields(start, n)
        data, target = src.read(start, n), node.read(dest, n)
        elf.differences(data, target, [o for o, _, _ in rr])
        if dest in (TLS, WORKER):
            off, r, sym = rr[0]
            require(r["r_info_type"] == 22 and "WORKER_THREAD_STATE" in sym.name, "worker TLS")
            tls.append((data[off:off+4], target[off:off+4]))
    require(tls[0] == tls[1] and tls[0][1].hex() == "78fbffff", "same worker TLS")
    return dict(target_sha256=elf.SHA, records=records, linked=addresses,
                target_descriptors=descriptors(node),
                worker_tls_displacements=[v.hex() for v in tls[0]]), bytes(bodies)


def replay(node, report, data):
    require(report["target_sha256"] == elf.SHA and len(data) == 852, "scope")
    require(descriptors(node) == report["target_descriptors"], "visitor bindings")
    call = node.read(0x54435B2, 10)
    require(call[:6].hex() == "ba3b000000e8" and elf.dest(call, 0x54435B2, 6) == ZIP,
            "59-slot caller")
    for row, va, off in zip(report["records"], (ZIP, BRIDGE), (0, 137), strict=True):
        require(row["start"] == va and row["source_offset"] == off and
                row["source_va"] == report["linked"][hex(va)], "body")
        n = node.ends[va] - va
        source, target = data[off:off+n], node.read(va, n)
        diff = check(node, row, source, target, report["linked"])
        require(row["raw_difference_offsets"] == diff and row["raw_equal_bytes"] == n-len(diff)
                and row["source_body_sha256"] == elf.sha(source)
                and row["target_body_sha256"] == elf.sha(target), "comparison")
        print(f"{va:#x} {n-len(diff)}/{n} raw, {n-4*len(FIELDS[va])} outside linker fields",
              "registered" if va == ZIP else "uncredited, panic paths differ")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    node = elf.target()
    records, bodies = HERE / "records.json", HERE / "rebuilt.hex"
    if args.elf:
        report, data = compare(node, args.elf)
        if args.record:
            records.write_text(json.dumps(report, indent=2) + "\n")
            bodies.write_text(data.hex() + "\n")
        require(report == json.loads(records.read_text()) and data == bytes.fromhex(bodies.read_text()),
                "build changed")
    replay(node, json.loads(records.read_text()), bytes.fromhex(bodies.read_text()))
