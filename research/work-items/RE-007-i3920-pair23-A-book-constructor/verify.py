"""Static #115 book construction comparison. Run at repository root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
import json
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import compare

if not __debug__:
    raise RuntimeError("assertions must be enabled")
packet = Path(__file__).resolve().parent
dest = Path("research/work-items") / packet.name
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
binary = Path("artifacts/node/115/hl-node")
assert len(sys.argv) in (3, 4)
save = sys.argv[3:] == ["--save"]
assert save or len(sys.argv) == 3
builds = [Path(d).resolve() / "linux" for d in sys.argv[1:3]]
assert builds[0] != builds[1]
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def hash_bytes(data):
    return sha256(data).hexdigest()


def hash_file(path):
    h = sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


assert hash_file(binary) == digest
node = ELFFile(binary.open("rb"))


def read(va, size):
    node.stream.seek(next(node.address_offsets(va, size)))
    block = node.stream.read(size)
    assert len(block) == size
    return block


def i32(data, offset):
    return unpack_from("<i", data, offset)[0]


def rows_for(starts):
    results = {}
    with open("work/index/node-115-fde.tsv") as f:
        next(f)
        for line in f:
            a, b, length, sec, fde, cie, lsda, _ = line.rstrip("\n").split("\t")
            start = int(a, 16)
            if start not in starts:
                continue
            assert sec == ".text" and start not in results
            assert int(b, 16) - start == int(length)
            pos = int(fde, 16)
            record = read(pos, 4 + i32(read(pos, 4), 0))
            assert pos + 8 + i32(record, 8) == start
            assert pos + 4 - i32(record, 4) == int(cie, 16)
            assert i32(record, 12) == int(length)
            if lsda:
                assert record[16] == 4 and pos + 17 + i32(record, 17) == int(lsda, 16)
            results[start] = (int(length), pos, record, int(lsda or "0", 16))
    assert set(results) == starts
    return results


# Complete FDEs and the immediate callees, recorded independently for each copy.
# Coordinates are virtual addresses, not offsets.
cases = {
    0x38cca40: (0x646f048, 0x3f11000, 0x38eea60, 0x38ed080),
    0x23e6390: (0x642edb0, 0x26a0430, 0x242cc40, 0x242d670),
}
links = {
    0x3f10940: (0x3f10952, 0x38cca40),
    0x38b3f90: (0x38b4230, 0x3f10940),
    0x2c53850: (0x2c53c01, 0x23e6390),
    0x2c56940: (0x2c56a27, 0x2c53850),
    0x446bf60: (0x446bf88, 0x3c42130),
    0x3c42130: (0x3c42384, 0x3c42660),
}
frames = rows_for(set(cases) | set(links) | {0x1680cab, 0x3c42660, 0x38f0490}
                  | {x for values in cases.values() for x in values[1:]})
edges = []
for owner, (site, callee) in links.items():
    code = read(owner, frames[owner][0])
    call = next(i for i in cs.disasm(code, owner) if i.address == site)
    assert call.mnemonic == "call" and call.bytes[0] == 0xe8
    assert call.operands[0].imm == callee
    edges.append([hex(owner), hex(site), hex(callee), call.bytes.hex()])
# Independent positive-price and copy-size evidence, including the spot zero guard.
observed = {
    0x3c426f8: "4d85ff0f84f3000000", 0x3c42718: "4c897b1066b8a201",
    0x446c1ba: "4c896b084c89731066c703a201",
    0x38b421b: "488b742428488b542430", 0x3f1097a: "ba20010000",
    0x2c53bdb: "4d85e40f849b010000", 0x2c53bf9: "488b7424184c89e2",
    0x2c53c3a: "ba20010000", 0x2fb02bf: "48c7c3b0fbffff64807b1000",
}
for site, code in observed.items():
    assert read(site, len(code) // 2).hex() == code
tls = next(seg for seg in node.iter_segments() if seg["p_type"] == "PT_TLS")
tls_offset = i32(read(0x2fb02bf, 7), 3)
assert -tls["p_memsz"] <= tls_offset and tls_offset + 17 <= 0
wanted = {0x646f048, 0x642edb0, 0x64df4c0}
relative = {a: x for a, kind, x in iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
            if a in wanted and kind == 8}
assert relative == {0x646f048: 0x450150, 0x642edb0: 0x450150, 0x64df4c0: 0x1680cab}
assert read(0x450150, 16) == bytes([255]) * 16
assert all(read(base, 32) == bytes(32) for base in (0x646f048, 0x642edb0))
plt = read(0x63f0a50, 6)
assert plt[:2] == b"\xff\x25"
slot = 0x63f0a56 + i32(plt, 2)
jump, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
         if r["r_offset"] == slot]
assert jump["r_info_type"] == 7
assert node.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"


def relocations(elf, name):
    for row in elf.get_section_by_name(".rela" + name).iter_relocations():
        sym = elf.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        yield row["r_offset"], row["r_info_type"], row["r_addend"], label


def function(elf):
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("book")
    data = elf.get_section(sym["st_shndx"]).data()
    assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
    assert sym["st_size"] == len(data)
    return data


def verify_builds():
    result = {}
    for name in ("old", "default", "book"):
        first, second = [ELFFile((d / (name + ".o")).open("rb")) for d in builds]
        code = function(first)
        assert function(second) == code
        refs = list(relocations(first, ".text.book"))
        assert refs == list(relocations(second, ".text.book"))
        result[name] = {"length": len(code), "sha256": hash_bytes(code)}
        if name == "old":
            assert code == (dest.parent / "RE-007-node115-m-dex-registry-a/book.bin").read_bytes()
        if name == "default":
            assert len(code) == 466
    assert len(code) == 477
    # Verify the two identical empty-map descriptors and their pointees.
    name, = {label for _, kind, _, label in refs if kind == 2}
    assert name.startswith(".data.rel.ro") and first.get_section_by_name(name).data() == bytes(32)
    (position, kind, addend, table), = relocations(first, name)
    assert (position, kind, addend) == (0, 1, 0)
    assert first.get_section_by_name(table).data()[:16] == read(0x450150, 16)
    # Compare FDE instructions with padding handled separately, plus full LSDA.
    eh_refs = {label: offset for offset, kind, add, label in relocations(first, ".eh_frame")
               if kind == 2 and add == 0}
    start = eh_refs[".text.book"] - 8
    assert eh_refs[".gcc_except_table.book"] == start + 17
    raw = first.get_section_by_name(".eh_frame").data()
    fde = raw[start:start + 4 + i32(raw, start)]
    lsda = first.get_section_by_name(".gcc_except_table.book").data()
    # Last object FDE has four extra DW_CFA_nop bytes at section end.
    assert len(fde) == 72 and fde[68:] == bytes(4) and len(lsda) == 28
    assert second.get_section_by_name(".gcc_except_table.book").data() == lsda
    return first, code, refs, result, fde, lsda


elf, body, refs, builds_record, obj_frame, obj_lsda = verify_builds()
kinds = [2, 2, 22, 2, 2, 4, 4, 4, 4, 9]
fields = [0x62, 0x6e, 0x7a, 0x110, 0x11b, 0x1b1, 0x1c3, 0x1cb, 0x1d3, 0x1d9]
assert [r[:3] for r in refs] == list(zip(fields, kinds, [-4, 12, -4, -4, 12] + [-4] * 5))
for idx, token in [(2, "RandomState"), (5, "get_or_init_slow"), (6, "IndexMap"),
                   (7, "Halfj2_"), (8, "_Unwind_Resume"), (9, "panic_in_cleanup")]:
    assert token in refs[idx][3]


def decode(code):
    instructions = list(cs.disasm(code, 0))
    assert sum(i.size for i in instructions) == len(code)
    return instructions


def frame_matches(fde, lsda):
    return (len(fde) == 68 and i32(fde, 0) == 64 and lsda == obj_lsda and
            fde[12:17] + fde[21:] == obj_frame[12:17] + obj_frame[21:68])


def flipped(data, at):
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1:]


def verify_window(va):
    size, fde_va, fde, lsda_va = frames[va]
    target = read(va, size)
    lsda = read(lsda_va, len(obj_lsda))
    assert size == len(body) and frame_matches(fde, lsda)
    assert all(not frame_matches(fde, flipped(lsda, n)) for n in range(len(lsda)))
    assert all(not frame_matches(flipped(fde, n), lsda)
               for n in list(range(4)) + list(range(12, 17)) + list(range(21, 68)))
    original, rebuilt = decode(target), decode(body)
    assert [i.size for i in original] == [i.size for i in rebuilt]
    base, slow, index, pair = cases[va]
    expected = [base, base + 16, tls_offset, base, base + 16, slow, index, pair,
                0x63f0a50, 0x64df4c0]
    records = []
    for (offset, kind, addend, label), destination in zip(refs, expected, strict=True):
        instr = next(i for i in rebuilt if i.address + i.size == offset + 4)
        suffix = instr.imm_offset if kind == 4 else instr.disp_offset
        assert instr.address + suffix == offset and body[offset:offset + 4] == bytes(4)
        row = dict(offset=offset, kind=kind, width=4, addend=addend, symbol=label)
        if kind == 22:
            row["relaxation"] = "gottpoff-ie-le"
            row["tls_offset"] = tls_offset
        else:
            row["destination"] = destination
        if destination in (slow, index, pair):
            row["local_size"] = elf.get_section_by_name(label).data_size
            row["linked_size"] = frames[destination][0]
        records.append(row)

    def matches(data, masks):
        try:
            metrics = compare(body, data, masks)
        except ValueError:
            return False
        return (metrics["relocation_qualified"] and
                all(i32(data, offset) == value - (0 if kind == 22 else va + offset + 4)
                    for (offset, kind, _, _), value in zip(refs, expected, strict=True)))

    assert matches(target, records)
    # Reject all field-byte changes too, even those that survive plain masking.
    assert not any(matches(flipped(target, n), records) for n in range(size))
    assert not any(matches(target, records[:j] + records[j+1:]) for j in range(len(records)))
    assert not any(matches(target, records[:j] + [dict(records[j], offset=offset+1)] + records[j+1:])
                   for j, offset in enumerate(fields))
    assert not matches(target[:-1], records) and not matches(target + b"\0", records)
    metrics = compare(body, target, records)
    assert metrics["equal_non_relocation_bytes"] == 434
    print(f"{va:#x}: {metrics['raw_equal_bytes']}/{size} raw, 434/434 outside 10 fields and TLS rewrite")
    print("  rejected 477 flips, 10 omitted + 10 shifted fields, 2 extent changes, 56 CFI + 28 LSDA flips")
    return dict(va=hex(va), target_sha256=hash_bytes(target), target_hex=target.hex(),
                relocations=records, metrics=metrics, fde_va=hex(fde_va), fde_hex=fde.hex(),
                lsda_va=hex(lsda_va), lsda_hex=lsda.hex())


def compare_pair_cleanup():
    # Already registered by RE-001-core-adapters-38ed080. Only check the
    # constructor's own dependency; do not propose another registration.
    va = 0x38ed080
    code = read(va, frames[va][0])
    name = refs[7][3]
    rebuilt = elf.get_section_by_name(name).data()
    records = []
    destinations = [0x38f0490, 0x38f0490, 0x63f0a50, 0x64df4c0]
    for (offset, kind, addend, label), dest_va in zip(
            relocations(elf, name), destinations, strict=True):
        assert dest_va == va + offset + 4 + i32(code, offset)
        assert addend == -4 and kind == (9 if dest_va == 0x64df4c0 else 4)
        if dest_va == 0x38f0490:
            assert "4Half" in label
            nested_size = elf.get_section_by_name(label).data_size
            assert nested_size == 564 and frames[dest_va][0] == 439
        records.append(dict(offset=offset, kind=kind, addend=addend,
                            symbol=label, destination=dest_va))
    result = compare(rebuilt, code, records)
    assert result["relocation_qualified"] and result["equal_non_relocation_bytes"] == 62
    print("Perp pair destructor 0x38ed080: 62/62 fixed. Nested Half mismatch 564 vs 439.")
    return dict(va=hex(va), target_hex=code.hex(), source_hex=rebuilt.hex(),
                metrics=result, relocations=records, half_sizes=[nested_size, frames[0x38f0490][0]])


def check_file(name, data):
    path = packet / name
    if save:
        path.write_bytes(data)
    assert path.read_bytes() == data, name


def encoded(data):
    return (json.dumps(data, indent=2) + "\n").encode()


print(packet.name, "node #115", digest)
print("Two builds match for the prior, default and selected constructor bodies and relocations.")
print(json.dumps(builds_record, sort_keys=True))
windows = [verify_window(va) for va in cases]
check_file("book.bin", body)
check_file("comparison.json", encoded(dict(
    sha256=digest, builds=builds_record, edges=edges,
    observed_bytes={hex(k): v for k, v in observed.items()},
    relative={hex(k): hex(v) for k, v in sorted(relative.items())}, unwind_slot=hex(slot),
    source_frame=obj_frame.hex(), source_lsda=obj_lsda.hex(), windows=windows,
    perp_pair_cleanup=compare_pair_cleanup(),
)))
for n, (name, component, market) in enumerate([
    ("candidate.json", "dex-registry", "PerpDex push_book"),
    ("spot-candidate.json", "orderbook", "SpotDeploy"),
]):
    item = windows[n]
    va = int(item["va"], 16)
    evidence = str(dest / "comparison.json")
    window = dict(id=f"node115-i3920-book-entry-{va:x}", component=component, target="node115",
                  label=f"{market} empty order book constructor (layout projection, {va:#x})",
                  start=va, end=va+len(body), target_body_sha256=item["target_sha256"],
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full .eh_frame FDE and Rust 1.95.0 STT_FUNC, CFI and LSDA checked",
                  source=dict(path=str(dest / "book.bin"), encoding="binary", offset=0,
                              length=len(body), body_sha256=hash_bytes(body)),
                  evidence=evidence, relocations=dict(path=evidence, pointer=["windows", n, "relocations"]))
    check_file(name, encoded(dict(schema_version=1, windows=[window])))
print("No captured program executed. No operand filled into Rust bytes.")
