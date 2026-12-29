"""Static Linux #115 comparison of the two cold quorum callers."""
import argparse
import hashlib
import json
import mmap
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PREVIOUS = Path("research/work-items/RE-012-node115-quorum-jobs-565cfe0/census.json")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Linked VA, size, FDE, LSDA, direct calls, expected remaining offsets.
CASES = (
    (0x5444CB0, 746, 0x1350084, 0x3A8B84, (0x565D042, 0x5662D10), [86, 104, 415, 432]),
    (0x59ED8F0, 854, 0x13A0074, 0x3E2B30, (0x4FC9B21, 0x4FC9F3A), [132, 150, 452, 471]),
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extract(root):
    pair = {}
    for path in sorted(root.glob("driver.node.*.o")):
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"], int):
                    continue
                if "cold_check" not in sym.name or "7install" not in sym.name:
                    continue
                if any(s in sym.name for s in ("3job", "4with", "15in_worker_cross")):
                    continue
                i = int("9in_worker" in sym.name)
                section = elf.get_section(sym["st_shndx"])
                raw = section.data()
                require(i not in pair and not sym["st_value"] and
                        sym["st_size"] == len(raw) == CASES[i][1], "complete unique symbol")
                relocs = []
                for rel in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    ref = table.get_symbol(rel["r_info_sym"])
                    symbol = ref.name or elf.get_section(ref["st_shndx"]).name
                    relocs.append([rel["r_offset"], rel["r_info_type"], rel["r_addend"], symbol])
                eh = elf.get_section_by_name(".eh_frame").data()
                lsda_index = elf.get_section_index(".gcc_except_table." + sym.name)
                pointers = {}
                for rel in elf.get_section_by_name(".rela.eh_frame").iter_relocations():
                    index = table.get_symbol(rel["r_info_sym"])["st_shndx"]
                    if index in (sym["st_shndx"], lsda_index):
                        require(index not in pointers and rel["r_info_type"] == 2
                                and not rel["r_addend"], "FDE relocation")
                        pointers[index] = rel["r_offset"]
                start = pointers[sym["st_shndx"]] - 8
                require(pointers[lsda_index] == start + 17, "exception pointer")
                length = struct.unpack_from("<I", eh, start)[0] + 4
                pair[i] = dict(symbol=sym.name, body=raw.hex(), fields=sorted(relocs),
                               fde=eh[start:start+length].hex(),
                               lsda=elf.get_section(lsda_index).data().hex())
    return [pair[0], pair[1]]


def spill_accesses(body, expected, slots):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    found = []
    end = 0
    for ins in decoder.disasm(body, 0):
        end = ins.address + ins.size
        for op in ins.operands:
            if op.type != capstone.x86.X86_OP_MEM or op.mem.base != capstone.x86.X86_REG_RSP:
                continue
            if op.mem.disp < 0xc0 and op.mem.disp + op.size > 0xa0:
                require(ins.mnemonic == "movaps" and op.size == 16 and not op.mem.index
                        and "xmm0" in ins.op_str, "isolated vector spill")
                found.append([ins.address + ins.disp_offset, op.mem.disp, op.access])
    require(end == len(body) and found == list(map(list, zip(
        expected, slots, [2, 2, 1, 1], strict=True))), "spill and reload pairs")
    return found


def analyze(index, src, prior, read):
    va, size, fde, lsda, calls, residual = CASES[index]
    for site in calls:
        require(read(site, 5) == b"\xe8" + struct.pack("<i", va - site - 5), "call xref")
    frame = bytes.fromhex(src["fde"])
    target_frame = read(fde, len(frame))
    location, extent = struct.unpack_from("<iI", target_frame, 8)
    require(fde + 8 + location == va and extent == size, "target FDE")
    require(fde + 17 + struct.unpack_from("<i", target_frame, 17)[0] == lsda, "target LSDA")
    require(frame[:4] == target_frame[:4] and frame[12:17] == target_frame[12:17]
            and frame[21:] == target_frame[21:], "CFI")
    require(read(lsda, len(src["lsda"]) // 2).hex() == src["lsda"], "LSDA")
    raw = bytes.fromhex(src["body"])
    code = read(va, size)
    original = bytes.fromhex(prior["body"])
    require(len(raw) == len(original) == size, "equal extents")
    prior_fields = [[r["offset"], r["kind"], r["addend"]] for r in prior["relocations"]]
    require([r[:3] for r in src["fields"]] == prior_fields, "field shape")
    operands, tls, dest = set(), set(), []
    for off, kind, addend, name in src["fields"]:
        require(kind in (2, 4, 9, 22) and raw[off:off+4] == bytes(4), "object operand")
        operands.update(range(off, off + 4))
        field = struct.unpack_from("<i", code, off)[0]
        if kind == 22:
            require(index and off == 26 and field == -0x488 and "WORKER_THREAD_STATE" in name
                    and raw[off-3:off] == b"\x48\x8b\x05"
                    and code[off-3:off] == b"\x48\xc7\xc0", "GOTTPOFF relaxation")
            tls.update(range(off-3, off))
        else:
            field += va + off - addend
        dest.append(hex(field))
    require(len(operands) == 4 * (23 + index * 4), "number of fields")
    require(dest[index:index+5] == ["0x5484670", "0x38d2920", "0x64e0ad0",
                                   "0x64e0af0", "0x64f01c0"], "ordered calls and mode")
    locations = (0x64B8B98, 0x64B8B80) if index else (0x64AAFE0, 0x64AAFC8)
    for addr, line, column in zip(locations, (1023, 1030), (21, 22), strict=True):
        require(hex(addr) in dest and read(addr+8, 16) == struct.pack("<QII", 16, line, column),
                "panic location")
    require(read(0x59EDBC6 if index else 0x5444F1D, 5) ==
            bytes.fromhex("c64424103d" if index else "c64424203d"), "L1HashNoQuorum")
    mask = operands | tls

    def diff(candidate, native, excluded):
        return [i for i, (x, y) in enumerate(zip(candidate, native, strict=True))
                if i not in excluded and x != y]

    before = diff(original, code, mask)
    after = diff(raw, code, mask)
    require(len(before) == 16 and after == residual, "diagnostic delta")
    for offset in residual:
        require({raw[offset], code[offset]} == {0xA0, 0xB0}, "spill offset")
    actual = spill_accesses(code, residual, [0xA0, 0xB0] * 2)
    model = spill_accesses(raw, residual, [0xB0, 0xA0] * 2)
    # Check the exact residual, including the values at all unmatched bytes.
    signature = [(i, code[i]) for i in residual]
    for i in set(range(size)) - mask:
        bad = bytearray(code)
        bad[i] ^= 1
        require([(j, bad[j]) for j in diff(raw, bad, mask)] != signature, "corruption")
    raw_diff = diff(raw, code, set())
    strict = diff(raw, code, operands)
    print(hex(va), "raw", size - len(raw_diff), "/", size, "field-only residual", strict,
          "TLS-aware residual", before, "->", after, "single-byte controls", size - len(mask))
    return dict(start=hex(va), size=size, xrefs=list(map(hex, calls)), fde=hex(fde),
                target_frame=target_frame.hex(), lsda=hex(lsda), body_sha256=digest(code),
                source_sha256=digest(raw), source=src, observed_destinations=dest,
                raw_difference_offsets=raw_diff, outside_four_byte_fields=strict,
                prior_tls_aware=before, remaining_tls_aware=after,
                target_spills=actual, object_spills=model,
                unmasked_controls=size - len(mask), identity=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    output = HERE / "comparison.json"
    previous = json.loads(PREVIOUS.read_bytes())["partial"]
    if args.builds:
        a, b = args.builds
        models = extract(a)
        require(a.resolve() != b.resolve() and models == extract(b), "independent exports")
        print("Two Linux object exports agree")
    else:
        require(not args.write, "supply two builds to regenerate")
        models = [r["source"] for r in json.loads(output.read_bytes())["rows"]]
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        require(digest(image) == SHA, "target SHA-256")
        print("RE-012-i3927-pair23-A-gossip node #115", SHA)
        elf = ELFFile(f)
        wanted = {0x64AAFE0: 0x44ACA3, 0x64AAFC8: 0x44ACA3, 0x64B8B98: 0x44ACA3,
                  0x64B8B80: 0x44ACA3, 0x64E0AD0: 0x1506E40, 0x64E0AF0: 0x1507680}
        relative = {a: t for a, k, t in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8 and a in wanted}
        require(relative == wanted, "file names and signature checks")
        loads = [s.header for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

        def read(va, n):
            s, = [s for s in loads if s.p_vaddr <= va and va+n <= s.p_vaddr+s.p_filesz]
            pos = va - s.p_vaddr + s.p_offset
            return image[pos:pos+n]

        require(read(0x44ACA3, 16) == b"node/src/node.rs", "source")
        diagnostic = b"'cold quorum l1 hash mismatch: computed=\xc0\x08 quorum=\xc0\x00"
        require(read(0x44AED5, len(diagnostic)) == diagnostic, "assertion")
        rows = [analyze(i, model, previous[i], read) for i, model in enumerate(models)]
    payload = json.dumps(dict(target=SHA, rows=rows), indent=2) + "\n"
    if args.write:
        output.write_text(payload, encoding="utf-8")
    require(output.read_text(encoding="utf-8") == payload, "export drift")


if __name__ == "__main__":
    main()
