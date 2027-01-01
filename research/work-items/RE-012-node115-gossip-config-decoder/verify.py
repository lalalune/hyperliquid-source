"""Verify the #115 gossip file loader, startup callers, and codec source provenance."""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys
import tarfile
import tomllib

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Each operand is a relative target, an immediate, exact registers, or pointed-to literal.
WITNESSES = {
    0x5645019: ("movups", b"ssip_config.json"), 0x5645024: ("movups", b"override_gossip_"),
    0x564502e: ("mov", 27), 0x5645036: ("call", 0x64e0950),
    0x5645052: ("je", 0x5645494), 0x56450c3: ("call", 0x57d25e0),
    0x5645c56: ("cmp", "bpl, byte ptr [rsp + 0x172]"), 0x5645c5e: ("jne", 0x5645d5c),
    0x5645d74: ("call", 0x64e74c8), 0x5645dce: ("lea", b"assertion failed: !res.read().root_node_ips.is_empty()"),
    0x57d260d: ("call", 0x64e0a10), 0x57d263d: ("call", 0x50dbcb0),
    0x57d304d: ("call", 0x50dbcb0), 0x50dbcc7: ("call", 0x64e0948),
    0x1500c37: ("cmp", 0x2f7e), 0x1500c8f: ("mov", 0x64e0918),
    0x1500c96: ("mov", "eax, dword ptr [r14 + 0x50]"), 0x1500c9c: ("jne", 0x1500cdc),
    0x1500c9e: ("mov", "qword ptr [rsp + 8], r14"), 0x1500cc5: ("lea", b"\xc0\x01/\xc0\x00"),
    0x50dbcdd: ("call", 0x64e0950), 0x1500d3d: ("call", 0x64e0930),
    0x1500dda: ("mov", 0xf000), 0x1500de3: ("cmp", 0x8000),
    0x50dbd8d: ("call", 0x64e0938), 0x50dbde0: ("lea", b"rmp"),
    0x50dbde7: ("mov", 3), 0x50dbdec: ("call", 0x159fca0), 0x50dbdf3: ("je", 0x50dbe2d),
    0x50dbe04: ("call", 0x64e09b8), 0x50dbe3c: ("call", 0x64e09c0),
    0x5ca4c25: ("call", 0x64dfca8), 0x50dbec3: ("call", 0x5257e30),
    0x5257e79: ("call", 0x5261d90), 0x5257ed7: ("movabs", 0x100002600),
    0x50dbf55: ("mov", 0), 0x50dbf5d: ("mov", 1), 0x50dbf65: ("mov", 32),
    0x50dbf7b: ("call", 0x48d0280), 0x50dbf89: ("jne", 0x50dbfb3),
    0x5262bee: ("cmp", 0), 0x5262bf6: ("mov", 0), 0x5262bfb: ("mov", 0),
    0x5262c1a: ("cmp", 2), 0x5262c1e: ("cmovne", "rcx, rdi"), 0x5262c28: ("and", 1),
    0x525e131: ("call", 0x58cb880), 0x58cb8d5: ("mov", "dword ptr [rbx + r13*4], r12d"),
    0x58cb902: ("call", 0x5ab1510), 0x525d685: ("cmp", b"Ip"), 0x525db42: ("cmp", b"Ip"),
    0x525e7bc: ("call", 0x525f3f0), 0x525e7cf: ("call", 0x51d3ca0),
    0x51d3cf3: ("bswap", "r10d"), 0x51d3cf6: ("bswap", "r11d"),
    0x51d3cf9: ("cmp", "r10d, r11d"), 0x525f4c4: ("call", 0x167ccb0),
}
# Field-error constructors place the name pointer at site and its length at site + 12.
FIELDS = {
    b"root_node_ips": (0x5262925, 0x48d1169, 0x5262fe3, 0x48d2164),
    b"try_new_peers": (0x5262a6c, 0x48d154a, 0x52630c4, 0x48d1fc3),
    b"chain": (0x5262b3c, 0x48d15b0, 0x5262f98, 0x48d20bf),
    b"reserved_peer_ips": (0x5262f32, 0x48d206b),
    b"n_gossip_peers": (0x526302e, 0x48d2113),
    b"split_client_blocks": (0x5263079, 0x48d2017),
}
SLOTS = {
    0x64e0950: 0x1500d20, 0x64e0930: 0x5c9c810, 0x64e0948: 0x1500c10,
    0x64e0a10: 0x15027d0, 0x64e0938: 0x5cab560, 0x64e09b8: 0x5ca4d50,
    0x64e09c0: 0x5ca4940, 0x64dfca8: 0x16815e0, 0x64e74c8: 0x5a5d3b7,
    0x64e0918: 0x64f06c0,
}
# Each edit changes the selected instruction's decoded meaning (or its literal).
CONTROLS = {
    0x50dbdf3: (0, 1), 0x50dbf65: (-2, 1), 0x50dbdec: (1, 8),
    0x5257ed7: (2, 1), 0x5262931: (-4, 1), 0x5645c5e: (1, 1),
    0x525e7cf: (1, 2), 0x1500c37: (-1, 1), 0x1500c8f: (-4, 8),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def native_report():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == DIGEST, "wrong node digest")
    sections, header = unwind_index(data)
    by_name = {section["name"]: section for section in sections}
    header_fdes = {row["start"]: row["fde"] for row in header}
    _, records = eh_frame_records(data, sections)
    fdes = {row["start"]: row for row in records if header_fdes.get(row["start"]) == row["fde"]}
    starts = sorted(fdes)

    def read(va, count):
        hits = [sec for sec in sections if sec["type"] != 8 and sec["address"] <= va
                and va + count <= sec["address"] + sec["size"]]
        require(len(hits) == 1, f"unmapped VA {va:#x}")
        off = hits[0]["offset"] + va - hits[0]["address"]
        return data[off:off + count]

    witnesses = dict(WITNESSES)
    for field, sites in FIELDS.items():
        for va in sites:
            witnesses[va] = ("lea", field)
            witnesses[va + 12] = ("mov", len(field))
    owners = set()
    for va in witnesses:
        owner = starts[bisect.bisect_right(starts, va) - 1]
        require(va < fdes[owner]["end"], f"outside FDE {va:#x}")
        owners.add(owner)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    result = [f"node115\t{DIGEST}", f"capstone\t{capstone.__version__}\tx86-64 Intel"]
    selected = {}
    for owner in sorted(owners):
        end = fdes[owner]["end"]
        body = read(owner, end - owner)
        cursor = owner
        for ins in md.disasm(body, owner):
            require(cursor == ins.address, "noncontiguous decode")
            cursor += ins.size
            if ins.address in witnesses:
                selected[ins.address] = ins
        require(cursor == end, f"incomplete FDE decode {owner:#x}")
        result.append(f"fde\t{owner:#x}\t{end:#x}\t{digest(body)}")
    require(selected.keys() == witnesses.keys(), "witness is not an instruction boundary")

    def check(ins, observation):
        mnemonic, expected = observation
        if ins is None or ins.mnemonic != mnemonic:
            return False
        if isinstance(expected, str):
            return ins.op_str == expected
        operand = ins.operands[-1]
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            target = ins.address + ins.size + operand.mem.disp
            if isinstance(expected, bytes):
                return read(target, len(expected)) == expected
            return target == expected
        return operand.type == X86_OP_IMM and operand.imm == expected

    for va, expected in sorted(witnesses.items()):
        ins = selected[va]
        require(check(ins, expected), f"decoded witness differs at {va:#x}: {ins.mnemonic} {ins.op_str}")
        result.append(f"insn\t{va:#x}\t{ins.bytes.hex()}\t{ins.mnemonic} {ins.op_str}\t{expected[1]!r}")
    rela = by_name[".rela.dyn"]
    offset = rela["offset"]
    matches = [(slot, kind, target) for slot, kind, target in struct.iter_unpack(
        "<QQq", data[offset:offset + rela["size"]]) if slot in SLOTS]
    require(sorted(matches) == sorted((s, 8, t) for s, t in SLOTS.items()), "unexpected relocations")
    result.extend(f"relative\t{slot:#x}\t{target:#x}" for slot, _, target in sorted(matches))
    for va, (index, mask) in CONTROLS.items():
        raw = bytearray(selected[va].bytes)
        raw[index] ^= mask
        ins = next(md.disasm(raw, va), None)
        require(not check(ins, witnesses[va]), f"accepted corrupted operand {va:#x}")
        result.append(f"rejected\t{va:#x}\t{raw.hex()}")
    print(f"{len(owners)} FDEs, {len(selected)} instructions, {len(matches)} relocations, {len(CONTROLS)} decoded corruption controls")
    return "\n".join(result) + "\n"


def package_report(archives):
    reference = ROOT / "research/work-items/RE-002-node115-serde-monomorph-wave3-census/harness_main/Cargo.lock"
    packages = tomllib.loads(reference.read_text())["package"]
    hashes = {(p["name"], p["version"]): p["checksum"] for p in packages if "checksum" in p}
    lines = ["name\tversion\tlicense\tpublished_crate_sha256\tfiles"]
    count = 0
    for directory in sorted((ROOT / "src/node-runtime/vendor").iterdir()):
        package = tomllib.loads((directory / "Cargo.toml").read_text())["package"]
        name, version = package["name"], package["version"]
        checksum = json.loads((directory / ".cargo-checksum.json").read_text())
        require(checksum["package"] == hashes[name, version], f"archive checksum differs: {name}")
        actual = {p.relative_to(directory).as_posix(): digest(p.read_bytes())
                  for p in sorted(directory.rglob("*")) if p.is_file() and p.name != ".cargo-checksum.json"}
        require(actual == checksum["files"], f"vendored source differs: {name}")
        if archives:
            archive = archives / f"{name}-{version}.crate"
            require(digest(archive.read_bytes()) == checksum["package"], f"wrong package archive: {name}")
            with tarfile.open(archive) as package_archive:
                original = {m.name.split("/", 1)[1]: digest(package_archive.extractfile(m).read())
                            for m in package_archive if m.isfile()}
            # cargo vendor omits source-control rules when unpacking published crates.
            omitted = original.keys() - actual.keys()
            require(all(Path(p).name in {".gitignore", ".gitattributes"} for p in omitted),
                    f"archive file missing: {name} {sorted(omitted)}")
            require(all(original.get(p) == sha for p, sha in actual.items()),
                    f"archive contents differ: {name}")
        count += len(actual)
        lines.append(f"{name}\t{version}\t{package['license']}\t{checksum['package']}\t{len(actual)}")
    print(f"{len(lines)-1} vendored packages, {count} upstream files verified")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the derived TSVs")
    parser.add_argument("--archives", type=Path, help="also verify against the original local .crate archives")
    args = parser.parse_args()
    for filename, report in [("native.tsv", native_report()), ("packages.tsv", package_report(args.archives))]:
        path = PACKET / filename
        if args.write:
            path.write_text(report)
        else:
            require(path.read_text() == report, f"retained file differs: {filename}")
