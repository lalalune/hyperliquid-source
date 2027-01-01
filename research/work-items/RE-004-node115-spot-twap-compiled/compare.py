"""RE-004 #3908, static whole-view comparison. No captured code is run."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
from collections import Counter

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-004-node115-spot-twap-view-units"))
import verify as ref
from fde_extents import eh_frame_records, uleb

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = {
    0x64e5a60: "lookup", 0x64dfee8: "fmtcNt", 0x64df6c8: "impyNt",
    0x64df6e8: "format_inner", 0x64e1890: "round", 0x64df480: "_rjem_malloc",
    0x64df830: "unwrap_failed", 0x64df620: "panic_bounds_check",
    0x64df848: "panic_const_sub_overflow", 0x64df498: "handle_error",
    0x64df4a0: "_rjem_sdallocx",
}
SIZES = {**{k: 8 for k in ref.CONSTANTS}, 0x451210: 16, 0x450170: 16,
         ref.AT_CHAR: 4, ref.HASH_CHAR: 4, ref.TEMPLATE: 3, ref.PURR: 9,
         ref.PURR + 8: 1, ref.SIZE_TABLE: 2048, ref.PRICE_TABLE: 2048}
# Disjoint stack regions, (target offset, object offset, size). Reuse within
# the same region is intentional, e.g. the lookup output and format arguments.
REGIONS = {
    "trigger": [(4, 12, 4), (8, 16, 8), (16, 32, 32), (48, 24, 8),
                (56, 80, 8), (64, 64, 16), (88, 112, 40), (128, 88, 24)],
    "running": [(5, 13, 3), (8, 16, 8), (16, 48, 32), (48, 32, 16),
                (64, 24, 8), (72, 96, 8), (80, 80, 16), (104, 128, 40), (144, 104, 24)],
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(data, base, count):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = list(decoder.disasm(data, base))
    check(len(ins) == count and sum(i.size for i in ins) == len(data), "extent")
    return ins


def contents(obj, symbol, objects):
    if symbol["st_shndx"] == "SHN_UNDEF":
        (obj, symbol), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                          if s.name == symbol.name and isinstance(s["st_shndx"], int)]
    sec = obj.get_section(symbol["st_shndx"])
    return sec.data()[symbol["st_value"]:]


def references(obj, name):
    table = obj.get_section_by_name(".rela.text." + name)
    syms = obj.get_section(table["sh_link"])
    return {r["r_offset"]: (r["r_info_type"], r["r_addend"], syms.get_symbol(r["r_info_sym"]))
            for r in table.iter_relocations()}


def bind(image, obj, objects, dest, relocation):
    kind, addend, sym = relocation
    label = sym.name or obj.get_section(sym["st_shndx"]).name
    check(addend == (4 if dest == ref.PURR + 8 else -4), "addend")
    result = dict(symbol=label, kind=kind, addend=addend, destination=hex(dest))
    if dest in GOT:
        check(kind == 9 and GOT[dest] in label, "GOT role")
        expected = ref.SLOTS.get(dest, 0x635de30)
        check(image.relative()[dest] == expected, "GOT value")
        result["resolved"] = hex(expected)
    elif dest == 0x63f0a50:
        check(kind == 4 and label == "_Unwind_Resume", "resume")
        plt = ref.blob_at(image, dest, 6)
        check(plt[:2] == b"\xff\x25" and dest + 6 + struct.unpack("<i", plt[2:])[0] == 0x64ee178, "PLT")
    else:
        check(kind == 2, "data role")
        data = contents(obj, sym, objects)
        if dest in ref.LOCATIONS:
            size, line, col = struct.unpack_from("<QII", data, 8)
            check(size and line and col, "location")
            result.update(source_location=[size, line, col], target_location=ref.LOCATIONS[dest])
        else:
            size = SIZES[dest]
            start = addend + 4
            original = ref.blob_at(image, dest, size)
            check(data[start:start+size] == original, "data " + hex(dest))
            result.update(bytes=size, sha256=sha(original))
    return result


def pads(data, ins):
    check(data[:4] == bytes.fromhex("ffff011b") and data[31:] == b"\0", "LSDA encoding")
    boundaries = {row.address-ins[0].address: i for i, row in enumerate(ins)}
    offsets = list(boundaries)
    boundaries[offsets[-1]+ins[-1].size] = len(ins)
    rows = []
    at = 4
    while at < 31:
        lo, at = uleb(data, at, 31)
        length, at = uleb(data, at, 31)
        pad, at = uleb(data, at, 31)
        action, at = uleb(data, at, 31)
        check(action == 0, "cleanup only")
        rows.append([boundaries[lo], boundaries[lo + length], boundaries[pad] if pad else None])
    return rows


def unwind(image, obj, f, name, a, b):
    syms = obj.get_section_by_name(".symtab")
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {}
    for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        symbol = syms.get_symbol(rel["r_info_sym"])
        check(rel["r_info_type"] == 2 and not rel["r_addend"], "frame PC32")
        refs[rel["r_offset"]] = symbol.name or obj.get_section(symbol["st_shndx"]).name
    start, = [pos-8 for pos, label in refs.items() if label == ".text." + name]
    cie = start+4-struct.unpack_from("<I", eh, start+4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality", "personality reference")
    src_cie = eh[cie:cie+32]
    dst_cie = ref.blob_at(image, f["cie"], 32)
    check(src_cie[:19]+src_cie[23:] == dst_cie[:19]+dst_cie[23:], "CIE")
    src = eh[start:start+84]
    dst = ref.blob_at(image, f["fde"], 84)
    for frame, ins in [(src, b), (dst, a)]:
        check(struct.unpack_from("<I", frame)[0] == 80 and frame[16] == 4
              and struct.unpack_from("<I", frame, 12)[0] == sum(row.size for row in ins), "FDE length")
        delta, = struct.unpack_from("<H", frame, 56)
        epilogue = next(row for row in ins if row.mnemonic == "pop")
        check(frame[55] == 3 and epilogue.address-ins[0].address == 17+delta, "CFI advance")
    check(src[21:56]+src[58:] == dst[21:56]+dst[58:], "CFI program")
    section = refs[start+17]
    check(section == ".gcc_except_table." + name, "LSDA relocation")
    lsda = obj.get_section_by_name(section).data()
    table = ref.blob_at(image, f["lsda"], 32)
    rows = pads(table, a)
    check(rows == pads(lsda, b) and sum(r[2] is not None for r in rows) == 2, "landing pads")
    return dict(target_fde=dst.hex(), source_fde=src.hex(), target_cie=dst_cie.hex(),
                source_cie=src_cie.hex(), target_lsda=table.hex(), source_lsda=lsda.hex(),
                ranges_by_instruction=rows, addresses=f)


def compare(image, objects, name, va, source=None):
    secname = ".text." + name
    obj, = [o for o in objects if o.get_section_by_name(secname)]
    text = obj.get_section_by_name(secname)
    if source is None:
        source = text.data()
    symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    check(symbol["st_value"] == 0 and obj.get_section(symbol["st_shndx"]).name == secname
          and symbol["st_size"] == len(source), "source symbol extent")
    original = ref.blob_at(image, va, image.exact_fde(va)[1] - va)
    count = 255 if name == "trigger" else 275
    a, b = decode(original, va, count), decode(source, 0, count)
    order = list(range(count))
    if name == "running":
        # The 7-instruction SSE conversion and the 3-instruction integer
        # minutes multiply have independent inputs. No branch enters either.
        order[193:203] = list(range(196, 203)) + list(range(193, 196))
        check([i.mnemonic for i in a[193:203]] == [
            "movsd", "unpcklps", "subpd", "movapd", "unpckhpd", "addsd",
            "divsd", "shr", "movabs", "mul"], "schedule")
    rels = references(obj, name)
    edges, branches, stack = [], [], []
    # Separate, temporary decoder input. Never substitute it for object bytes.
    decoder_input = bytearray(source)
    for i, x in enumerate(a):
        y = b[order[i]]
        check(x.mnemonic == y.mnemonic, "opcode")
        if x.mnemonic.startswith("j"):
            dst, = [k for k, row in enumerate(a) if row.address == x.operands[0].imm]
            check(b[order[dst]].address == y.operands[0].imm and
                  (name != "running" or not 193 <= dst < 203), "branch")
            branches.append([i, dst])
        elif "[rsp" in x.op_str:
            def slot(row):
                mem, = [o for o in row.operands if o.type == cs.CS_OP_MEM]
                check(mem.mem.base == cs.x86.X86_REG_RSP and not mem.mem.index, "stack base")
                return mem.mem.disp, mem.size
            p, width = slot(x)
            q, width2 = slot(y)
            # LEA supplies just a pointer. Its consumers are checked by replay.
            used = 1 if x.mnemonic == "lea" else width
            check(width == width2 and any(0 <= p-t == q-r <= n-used for t,r,n in REGIONS[name])
                  and x.op_str.split("[rsp")[0] == y.op_str.split("[rsp")[0] and x.op_str.split("]")[1] == y.op_str.split("]")[1], f"slot {i} {x.op_str} {y.op_str}")
            stack.append(i)
        elif "[rip" in x.op_str or x.mnemonic == "call":
            check(x.bytes[:-4] == y.bytes[:-4] and y.bytes[-4:] == bytes(4), "reference encoding")
            dest = x.address + x.size + struct.unpack("<i", x.bytes[-4:])[0]
            off = y.address + y.size - 4
            edge = bind(image, obj, objects, dest, rels.pop(off))
            edges.append(dict(site=hex(x.address), source_offset=off, **edge))
            struct.pack_into("<i", decoder_input, off, dest - (va + off + 4))
        else:
            check(x.bytes == y.bytes, f"plain instruction {i}")
    check(not rels, "unconsumed relocation")
    # Account for the entire extent delta through disp8 <-> disp32 changes.
    changes = Counter()
    for i, x in enumerate(a):
        y = b[order[i]]
        if x.size != y.size:
            check(i in stack and y.size-x.size == y.disp_size-x.disp_size,
                  "non-stack length difference")
            changes[x.disp_size, y.disp_size] += 1
    check(changes == {(1, 4): 6, (4, 1): 4}, "stack displacement widths")
    report = dict(start=hex(va), end=hex(va + len(original)), target_bytes=len(original),
                  source_bytes=len(source), target_sha256=sha(original), source_sha256=sha(source),
                  raw_equal_positions=sum(x == y for x, y in zip(original, source)),
                  instructions=count, stack_regions=REGIONS[name], stack_instructions=stack,
                  branches=branches, references=edges)
    return report, source, decoder_input, a, b, order


def run(directory):
    image = ref.x.load_image(expected=DIGEST)
    ref.static_checks(image)
    ref.tables(image)
    frames = {f["start"]: f for f in eh_frame_records(image.blob, image.sections)[1]
              if f["start"] in (ref.TRIGGER, ref.RUNNING)}
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in
               sorted(directory.glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
    out = dict(target=DIGEST, captured_binary_executed=False)
    inputs = {}
    mutations = []
    for name, va in [("trigger", ref.TRIGGER), ("running", ref.RUNNING)]:
        report, raw, bound, a, b, order = compare(image, objects, name, va)
        inputs.update({va+i: v for i, v in enumerate(bound)})
        for at, value in ref.MUTATIONS:
            if va <= at < ref.FDE[va]:
                i, = [i for i, ins in enumerate(a) if ins.address <= at < ins.address + ins.size]
                offset = b[order[i]].address + at - a[i].address
                check(raw[offset] == original_byte(image, at) != value, "mutation mapping")
                mutations.append((va + offset, value))
        # Stack alias, redirected branch, and damaged relocation operand.
        slot = b[report["stack_instructions"][0]]
        jump = next(ins for ins in b if ins.mnemonic.startswith("j"))
        for offset in [slot.address + slot.disp_offset, jump.address + jump.imm_offset,
                       report["references"][0]["source_offset"]]:
            damaged = bytearray(raw)
            damaged[offset] ^= 1
            try:
                compare(image, objects, name, va, bytes(damaged))
            except ValueError:
                pass
            else:
                raise AssertionError("accepted corruption")
        obj, = [o for o in objects if o.get_section_by_name(".text." + name)]
        report["unwind"] = unwind(image, obj, frames[va], name, a, b)
        out[name] = report
    cases = ref.edge_cases() + list(ref.random_cases(2000, ref.TRIGGER))
    native, rebuilt = ref.machine_for(image), ref.machine_for(image, inputs)
    counts = Counter()
    reference = []
    for case in cases:
        expected = observe(native, case)
        check(observe(rebuilt, case) == expected, f"output {case.row()}")
        reference.append(expected)
        counts[(case.kind, expected[0] if expected[0] == "ok" else expected[1].split(":")[0])] += 1
    out["cases"] = len(cases)
    out["outcomes"] = {f"{kind}:{status}": n for (kind, status), n in sorted(counts.items())}
    out["rejected"] = {}
    for at, value in mutations:
        machine = ref.machine_for(image, {**inputs, at: value})
        for i, case in enumerate(cases):
            if observe(machine, case) != reference[i]:
                out["rejected"][hex(at)] = i
                break
        else:
            raise AssertionError("mutation survived " + hex(at))
    for name, va in [("trigger", ref.TRIGGER), ("running", ref.RUNNING)]:
        out[name]["reached"] = [sum(va <= pc < va + size for pc in m.seen) for m, size in
                               [(native, out[name]["target_bytes"]), (rebuilt, out[name]["source_bytes"])]]
    return out


def original_byte(image, at):
    return ref.blob_at(image, at, 1)[0]


def observe(machine, case):
    result, fix = ref.interpret(machine, case)
    strings = []
    for ptr, (text, capacity) in fix.strings.items():
        strings.append(text if text is not None else machine.memory.bytes_at(ptr, capacity))
    return (*result, tuple(fix.calls), tuple(strings))


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), sort_keys=True, indent=2))
