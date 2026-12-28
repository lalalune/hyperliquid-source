"""RE-012 #3927. Resolve six ambiguous boundaries and compare eight Rust formatter tables."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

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
sys.path.insert(0, str(HERE))
import witness
from witness import VT, require
from unwind_compare_115 import SHA256, load_target

SHARD = ROOT / "research/data-windows/fp-node-runtime-formatter-boundaries.json"
# Table -> compiler coercion, drop, method. The two NodeError instantiations
# have distinct placement but must match the same object sections.
TABLES = {
    0x63FBF50: ("indexed", 0, 0x1500A40),
    0x63FF5D0: ("signed", 0, 0x1585010),
    0x64332E0: ("status", 0, 0x2C7C740),
    0x644EFC0: ("hardfork", 0, 0x2CD5190),
    0x64AAD80: ("overflow", 0, 0x56569C0),
    0x64AADA0: ("hex_error", 0, 0x5C4D9B0),
    0x64AAEA0: ("node_error", 0x56309C0, 0x564A710),
    0x64B83F8: ("node_error", 0x5A4B050, 0x5A8A880),
}
# Adjacent 32-byte tables. The word at left+24 used to be counted as a drop.
# Check the two independent RIP-relative loads and the method at each end.
PAIRS = {
    0x642FC80: (0x2453910, 0x241ED40),
    0x64332E0: (0x2C7C740, 0x241F210),
    0x64AAD80: (0x56569C0, 0x5C4D9B0),
    0x64AAEA0: (0x564A710, 0x543C510),
    0x64AB590: (0x5431A50, 0x564D200),
    0x64B83F8: (0x5A8A880, 0x57D1030),
}
READERS = {
    0x63FBF50: (0x14FF880, 171),
    0x63FF5D0: (0x1573090, 4769),
    0x642FC80: (0x241FF40, 70),
    0x642FCA0: (0x241FF40, 110),
    0x64332E0: (0x2D48F30, 254),
    0x6433300: (0x2D48000, 274),
    0x644EFC0: (0x2C7C740, 59),
    0x64AAD80: (0x5601E50, 14702),
    0x64AADA0: (0x564A410, 430),
    0x64AAEA0: (0x5444CB0, 636),
    0x64AAEC0: (0x5654BF0, 3652),
    0x64AB590: (0x5656A20, 116),
    0x64AB5B0: (0x5656A20, 133),
    0x64B83F8: (0x59ED8F0, 741),
    0x64B8418: (0x5A8A880, 772),
}
LITERALS = {
    "indexed": {14: "struct IndexedArtifactSerde"},
    "signed": {14: "struct SignedIndexedUpload"},
    "status": {52: "latest_consensus_round", 66: "hardfork", 80: "GossipStatus",
               87: "hardfork_height", 128: "latest_height"},
    "hardfork": {34: "Hardfork", 63: "version", 103: "round"},
    "overflow": {50: "Overflow"},
    "hex_error": {19: "Invalid input length"},
}


def read(image, address):
    pos = image._offset(".data.rel.ro", address)
    image._offset(".data.rel.ro", address+31)
    return image.data[pos:pos+32]


def caller(image, address, start, field):
    size = image.fdes[start]["end"] - start
    code = image.body(start, size)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ins = next(i for i in decoder.disasm(code, start) if i.address + i.disp_offset == start + field)
    require(ins.mnemonic == "lea" and ins.disp_size == 4 and ins.operands[1].type == X86_OP_MEM
            and ins.operands[1].mem.base == X86_REG_RIP and ins.address + ins.size + ins.disp == address,
            f"reader of {address:#x}")
    return dict(parent=start, size=size, sha256=sha256(code).hexdigest(), field=field,
                instruction=ins.address, raw=ins.bytes.hex())


def boundaries(image, dyn):
    pairs = []
    for base, methods in PAIRS.items():
        headers = []
        for addr, method in zip((base, base+32), methods, strict=True):
            raw = read(image, addr)
            zero, size, align, slot = struct.unpack("<4Q", raw)
            require(zero == slot == 0 and size > 0 and align in (1, 4, 8) and size % align == 0, "header")
            require(dyn.get(addr+24) == (8, method) and method in image.fdes, "method")
            require(all(addr+i not in dyn for i in (8, 16)), "layout relocation")
            drop = dyn.get(addr)
            if drop:
                require(drop[0] == 8 and drop[1] in image.fdes, "drop")
            headers.append(dict(base=addr, size=size, align=align, drop=drop[1] if drop else 0, method=method))
        require(not headers[1]["drop"] and headers[1]["size"] in (1, 8, 16), "ambiguous successor")
        pairs.append(dict(rejected=base+24, headers=headers))
    return pairs


def method(image, name, obj, dest):
    body = bytes.fromhex(obj["body"])
    require(image.fdes[dest]["end"] == dest + len(body), f"method extent {dest:#x}")
    code = image.body(dest, len(body))
    result = VT["bp"].compare(body, code, obj["fields"])
    require(result["relocation_qualified"], f"method {dest:#x}")
    sites = {}
    for f in obj["fields"]:
        pos = f["offset"]
        require(f["addend"] == -4 and f["kind"] in (2, 4, 9), "method relocation")
        ref = VT["displacement"](code, dest, pos)
        sites[pos] = ref
        if f["kind"] == 9:
            require(int(image.slots[ref], 16) in image.fdes, "method GOT reference")
        if f["kind"] == 4:
            require(ref in image.fdes, "method direct call")
    if obj["offset"] == 0:
        require("drop_in_place" in obj["section"] and
                all(int(image.slots[sites[p]], 16) == 0x635DE30 for p in (80, 129, 179)), "node error release")
    else:
        for pos, literal in LITERALS.get(name, {}).items():
            off = image._offset(".rodata", sites[pos])
            require(image.data[off:off+len(literal)] == literal.encode(), "formatter text")
        if name == "status":
            require(sites[59] == 0x644EFC0, "nested hardfork")
    return dict(address=dest, target_sha256=sha256(code).hexdigest(), comparison=result, destinations=sites)


def compare(image, dyn, obj):
    rows, windows, data = [], [], bytearray()
    for addr, (label, drop, fmt) in TABLES.items():
        table = obj["tables"][label]
        methods = table["methods"]
        source, target = bytes.fromhex(table["body"]), read(image, addr)
        require(len(source) == 32 and [m["offset"] for m in methods] == ([0, 24] if drop else [24]),
                "compiler table slots")
        fields, proofs = [], []
        for m in methods:
            dest = drop if m["offset"] == 0 else fmt
            fields.append(dict(offset=m["offset"], width=8, kind=8, addend=dest))
            proofs.append(method(image, label, m, dest))
        result = VT["bp"].compare_data(source, target, fields, dyn, addr)
        require(result["raw_equal"] and result["relocation_qualified"], "table comparison")
        evidence = str((HERE/"records.json").relative_to(ROOT))
        windows.append(dict(
            id=f"node115-runtime-formatter-{addr:x}", component="node-runtime", target="node115",
            label=f"{label} formatter table at {addr:#x}", section=".data.rel.ro",
            address=addr, size=32, target_body_sha256=sha256(target).hexdigest(),
            source=dict(path=str((HERE/"tables.bin").relative_to(ROOT)), encoding="binary",
                        offset=len(data), length=32, body_sha256=sha256(source).hexdigest()),
            source_kind="Rust 1.95.0 ThinLTO trait table with #115 RELATIVE addends",
            boundary_basis="Full compiler section, decoded caller LEA and matching method FDEs",
            evidence=evidence, relocations=dict(path=evidence, pointer=["tables", len(rows), "relocations"])))
        rows.append(dict(address=addr, role=label, body=source.hex(), relocations=fields,
                         comparison=result, methods=proofs))
        data.extend(source)
    return rows, bytes(data), dict(schema_version=1, windows=[], data_windows=windows)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_target()
    dyn = VT["dynamic"](image)
    path = HERE/"compiler.json"
    obj = witness.rebuild() if args.rebuild or args.write else json.loads(path.read_bytes())
    for name, value in obj["inputs"].items():
        require(witness.digest(HERE.parent/name) == value, "witness source drift")
    readers = {hex(a): caller(image, a, *site) for a, site in READERS.items()}
    pairs = boundaries(image, dyn)
    rows, blob, shard = compare(image, dyn, obj)
    controls = VT["controls"](rows, dyn)
    record = dict(target_sha256=SHA256, pairs=pairs, readers=readers, tables=rows, controls=controls)
    for name, payload in [(path, obj), (HERE/"records.json", record), (HERE/"tables.bin", blob), (SHARD, shard)]:
        raw = payload if isinstance(payload, bytes) else (json.dumps(payload, indent=2)+"\n").encode()
        if args.write:
            name.write_bytes(raw)
        require(name.read_bytes() == raw, name.name)
    print("RE-012 #3927 offline Linux x86-64 #115", SHA256)
    print("Rejected starts", [hex(p["rejected"]) for p in pairs], "readers", len(readers))
    for row in rows:
        print(hex(row["address"]), row["role"],
              [(hex(m["address"]), m["comparison"]["bytes"]) for m in row["methods"]])
    checks = [m["comparison"] for row in rows for m in row["methods"]]
    print(len(rows), "tables", len(blob), "raw-equal bytes", len(checks), "function comparisons")
    print("Outside function fields", sum(c["equal_non_relocation_bytes"] for c in checks),
          "of", sum(c["non_relocation_bytes"] for c in checks))
    print("Rejected mutations", controls)


if __name__ == "__main__":
    main()
