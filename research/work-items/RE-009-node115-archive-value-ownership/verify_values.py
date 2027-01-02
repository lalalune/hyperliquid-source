"""Check the archive transaction collector and its ownership graph against node #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-joins"))
from verify_join import (COPY, FREE, Image, Object, PANIC, SHA256, UNWIND, at, compare,
                         destination, import_name, load_image, relative, require, sha, signed)

F, P, U = FREE[0], PANIC[0], UNWIND[0]
J, T, L, M = 0x48155c, 0x48156c, 0x6410a90, 0x64df6b8
INDIRECT = {a: (b, name) for a, b, name in [
    FREE, PANIC, COPY, (M, 0x1680e80, "panic_fmt"),
    (0x64df498, 0x141e264, "raw_vec12handle_error"), (0x64df480, 0x6355830, "_rjem_malloc"),
    (0x64e22b8, 0x176d6c0, "TransactionSignedWire"),
]}
OTHER = {
    0x1768cd0: "transaction..TransactionWire", 0x230e6e0: "EvmArchiveBlock",
    0x23001a0: "EthereumTxEnvelope", 0x3d85960: "EthereumTxEnvelope",
    0x244c1f0: "10dying_next", 0x2327e80: "ops..drop..Drop",
}
# Trace one path per distinct FDE. The two decoder calls use the same GOT slot.
CALLS = {
    0x1968f20: {0x4ce: 0x41d5d90, 0xc75: 0x41d5d90},
    0x41d5d90: {0x15: 0x176cc20, 0xb7: 0x43140f0, 0x230: 0x4231a30, 0x329: 0x4232010},
    0x176cc20: {0x78: 0x176ef00, 0x1e7: 0x176bde0, 0x227: 0x176c350},
    0x43140f0: {0x336: 0x4356260},
    0x4356260: {0x17b: 0x4357cf0},
    0x4357cf0: {0x1d8: 0x4354650, 0x1e4: 0x43574d0},
    0x3d85960: {0xef: 0x3d93690, 0x195: 0x3d93750},
    0x2b2be60: {0x508: 0x2a978d0},
    0x2a978d0: {0x5f: 0x2aa5160, 0x8d: 0x2310540, 0x298: 0x2abb810, 0x2f0: 0x2ac26c0},
    0x2b230d0: {0x257: 0x2698000},
    0x2698000: {0x4c4: 0x231bc30, 0x4f8: 0x26b51d0, 0x5b3: 0x26a7a70},
    0x231bc30: {0x110: 0x2781840},
    0x26b51d0: {0x2a: 0x26ac2d0, 0x23e: 0x26b3210, 0x290: 0x26b5ba0},
    0x2781840: {0x2a: 0x277aef0, 0x23e: 0x2781b80, 0x290: 0x27839f0},
    0x230e6e0: {0x28: 0x23046c0, 0x129: 0x24af750},
    0x23046c0: {7: 0x2303080, 0x10: 0x2311f50},
    0x24af750: {0x81: 0x2483990, 0xf1: 0x24abca0},
    0x2483990: {0xce: 0x2434c60},
}


def vec(item):
    return {49: item, 94: F, 145: item, 176: F, 184: U, 190: P}


def body(tx, ommers, withdrawals=None):
    fields = {49: tx, 80: F, 172: F, 220: F, 319: F, 327: P, 353: tx, 384: F, 393: ommers}
    if withdrawals:
        return fields | {405: withdrawals, 413: U, 419: P, 425: P}
    return fields | {422: F, 430: U, 436: P, 442: P}


SPECS = {
    0x176ef00: ("Collect checked archive transactions", "SpecFromIterNested", {
        50: 0x64df498, 87: 0x64df480, 191: COPY[0], 229: 0x64e22b8,
        295: 0x1769c30, 380: 0x1769c30, 390: 0x176feb0, 398: P, 409: 0x1769c30, 417: U, 423: P}),
    0x1769c30: ("Signed transaction iterator release", "vec..into_iter..IntoIter",
                {65: 0x1768cd0, 106: F, 144: 0x1768cd0, 176: F, 184: U, 190: P}),
    0x176feb0: ("Converted envelope vector release", "vec..Vec", vec(0x176fa90)),
    0x2303080: ("Archive transaction vector release", "vec..Vec", vec(0x23001a0)),
    0x176fa90: ("Converted envelope release", "EthereumTxEnvelope", {
        27: J, 108: F, 191: F, 263: F, 335: F, 366: F, 438: F, 508: F, 580: F, 655: F, 693: F,
        749: T, 756: L, 767: M, 800: T, 807: L, 818: M, 829: P, 862: T, 869: L, 880: M, 891: P,
        916: T, 923: L, 934: M, 942: P, 967: T, 974: L, 985: M, 993: P, 1019: U, 1026: T,
        1033: L, 1044: M, 1052: P}),
    0x176bde0: ("Converted body release", "block..BlockBody", body(0x176fa90, 0x176c350, 0x176c320)),
    0x4231a30: ("Admission body release", "block..BlockBody", body(0x3d85960, 0x4234030, 0x4234000)),
    0x4232010: ("Admission block release", "checked..CheckedBlock",
                {44: 0x4231a30, 62: 0x4231a30, 70: U, 76: P}),
    0x3d93690: ("Blob transaction payload release", "TxEip4844", {38: F, 109: F, 140: F}),
    0x3d93750: ("Authorization transaction payload release", "TxEip7702", {38: F, 106: F, 144: F}),
    0x4354650: ("Optional trie key changes release", "AddedRemovedKeys", {62: F, 120: F}),
    0x43574d0: ("Trie key tracking release", "AddedRemovedKeysTracking", {20: F, 42: F}),
    0x26a7a70: ("Archive height and row vector release", "u64$C$node115_archive", vec(0x230e6e0)),
    0x2309a30: ("Archive log release", "log..Log", {27: F}),
    0x2310540: ("Archive receipt release", "wire..ReceiptWire",
                {28: F, 140: F, 189: 0x2309a30, 221: F, 229: U, 235: P}),
    0x2434c60: ("Precompile map iterator cleanup", "btree..map..IntoIter",
                {21: 0x244c1f0, 55: 0x244c1f0, 199: U, 205: P}),
    0x24ab500: ("Precompile pair release", "ReadPrecompileResult", {108: U, 114: P}),
    0x24abca0: ("Precompile slice release", "ReadPrecompileResult", {157: 0x24ab500, 170: U, 176: P, 182: P}),
}
for addr in (0x176c320, 0x4234000):
    SPECS[addr] = ("Optional withdrawals release", "Withdrawals", {29: F})
for addr in (0x176c350, 0x2311f50, 0x2ac0b50, 0x26b57d0, 0x27837f0, 0x4234030):
    SPECS[addr] = ("Ommer header vector release", "header..Header", {105: F, 190: F, 198: U, 204: P})
for caller, block, ommers, receipts, system in [
    ("Point", 0x2aa5160, 0x2ac0b50, 0x2abb810, 0x2ac26c0),
    ("Range", 0x26ac2d0, 0x26b57d0, 0x26b3210, 0x26b5ba0),
    ("Range iterator", 0x277aef0, 0x27837f0, 0x2781b80, 0x27839f0),
]:
    SPECS[block] = (caller+" body release", "block..BlockBody", body(0x23001a0, ommers))
    SPECS[receipts] = (caller+" receipt vector release", "wire..ReceiptWire",
                       {46: 0x2310540, 92: F, 142: 0x2310540, 174: F, 182: U, 188: P})
    SPECS[system] = (caller+" system vector release", "wire..SystemTxWire",
                     {8: 0x2327e80, 43: F, 82: F, 90: U})


def extent(img, va):
    return at(img, va, img.exact_fde(va)[1]-va)


def trace(node, md):
    paths = []
    for start, calls in CALLS.items():
        code = extent(node, start)
        instructions = {i.address-start: i for i in md.disasm(code, start)}
        for off, child in calls.items():
            if start == 0x1968f20 or start+off == 0x41d5da5:
                slot = relative(node, start+off, b"\xff\x15")
                require(slot == (0x64e25a8 if start == 0x1968f20 else 0x64e22d8), "decoder GOT")
                dest = node.relative()[slot]
            else:
                dest = relative(node, start+off, b"\xe8")
            require(instructions[off].mnemonic == "call" and dest == child, f"caller {start:#x}+{off:#x}")
            node.exact_fde(child)
            paths.append([start, off, child])
    reached = {0x1968f20, 0x2b2be60, 0x2b230d0}
    for _ in range(len(CALLS)):
        for parent in list(reached):
            reached.update(CALLS.get(parent, {}).values())
            if parent in SPECS:
                reached.update(SPECS[parent][2].values())
    require(not set(SPECS)-reached, "detached target")
    return paths


def check_table(offsets):
    require(offsets == [0x28, 0x19c, 0x52, 0xed], "envelope arms")


def data(img, target, ref, start):
    if target == J:
        table = [ref+signed(at(img, ref+4*i, 4))-start for i in range(4)]
        check_table(table)
        return table
    if target == T:
        message = b"internal error: entered unreachable code: invalid Once state"
        require(at(img, ref, len(message)) == message, "Once message")
        return message.decode()
    size, line, col = struct.unpack("<QII", at(img, ref+8, 16))
    path = at(img, img.relative()[ref], size)
    require(path.endswith(b"/library/std/src/sys/sync/once/futex.rs") and
            (line, col) == (91, 18), "Once diagnostic")
    return [path.decode(), line, col]


def match(addr, code, raw, masks):
    result = compare(code, raw, masks)
    require(result["relocation_qualified"], "instruction mismatch")
    for off, target in SPECS[addr][2].items():
        require(addr+off+4+signed(raw, off) == target, f"operand {addr:#x}+{off}")
    return result


def candidates(binary):
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            addr, size, _, name = line.split()
            names.setdefault(name, {})[int(addr, 16)] = int(size, 16)
    deps = binary.parent/"deps"
    stem, = [f.name for f in sorted(deps.glob("block_join-*")) if f.samefile(binary)]
    by_size = {}
    for f in sorted(deps.glob(stem+".*.o")):
        if ".block_join." not in f.name and ".node115_archive_block-" not in f.name:
            continue
        buf = f.read_bytes()
        if not buf.startswith(b"\x7fELF"):
            continue
        obj = Object(buf)
        for sec, (name, code, fields) in obj.functions.items():
            for va, size in names.get(name, {}).items():
                if len(code) == size:
                    by_size.setdefault(size, []).append((va, obj, sec))
    return names, by_size


def select(addr, raw, linked, names, by_size):
    role, marker, fields = SPECS[addr]
    for va, obj, sec in sorted(by_size.get(len(raw), ()), key=lambda hit: hit[0]):
        symbol, code, rels = obj.functions[sec]
        if marker not in symbol or [o for o, _, _ in rels] != list(fields):
            continue
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        if not compare(code, raw, masks)["relocation_qualified"]:
            continue
        if not compare(code, extent(linked, va), masks)["relocation_qualified"]:
            continue
        for o, k, _, (label, _, _) in obj.edges(sec):
            if k == 2 or label in ("_Unwind_Resume", "memcpy"):
                continue
            dest = destination(linked, va, o)
            if k == 9:
                dest = linked.relative().get(dest)
            if dest not in names.get(label.removeprefix(".text."), {}):
                break
        else:
            return va, obj, sec, masks
    raise ValueError(f"missing {addr:#x} {role}")


def verify(binary):
    node = load_image()
    linked = Image(binary.read_bytes())
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    calls = trace(node, md)
    prior = json.loads((HERE/"bytes-1.12.2.json").read_bytes())
    old = bytes.fromhex(prior["source_hex"])
    receipt = extent(node, 0x2310540)
    result = compare(old, receipt, prior["relocations"])
    require(result == prior["comparison"] and result["non_relocation_difference_offsets"]
            == [50, 51, 54, 55, 57, 58, 59], "receipt baseline")
    for buf, mnemonic in [(old, "mov"), (receipt, "lea")]:
        op, = [i for i in md.disasm(buf, 0) if i.op_str == "rdi, [r15 + 0x30]" or
               i.op_str == "rdi, qword ptr [r15 + 0x30]"]
        require(op.mnemonic == mnemonic, "bytes drop argument")
    names, by_size = candidates(binary)
    bodies, rows = bytearray(), []
    for addr, (role, marker, fields) in SPECS.items():
        raw = extent(node, addr)
        va, obj, sec, masks = select(addr, raw, linked, names, by_size)
        symbol, code, rels = obj.functions[sec]
        require(code == obj.data[sec], "section size")
        ins = list(md.disasm(raw, addr))
        require(sum(i.size for i in ins) == len(raw), "decode")
        if addr == 0x176ef00:
            require([(i.address, i.operands[-1].imm) for i in ins
                     if i.address in (0x176efd0, 0x176efe9, 0x176eff0, 0x176f000, 0x176f065)]
                    == [(0x176efd0, 304), (0x176efe9, 304), (0x176eff0, 336),
                        (0x176f000, 336), (0x176f065, 304)], "conversion strides")
        refs = []
        for field, (o, k, a, (label, _, _)) in zip(rels, obj.edges(sec), strict=True):
            target = fields[o]
            kind = 2 if target in (J, T, L) else 9 if target in INDIRECT else 4
            require((o, k, a) == field == (o, kind, -4) and code[o:o+4] == bytes(4), "RELA")
            op, = [i for i in ins if i.address+i.size == addr+o+4]
            require((op.imm_size if k == 4 else op.disp_size) == 4, "operand")
            ld = destination(linked, va, o)
            name = label.removeprefix(".text.")
            ref = dict(offset=o, destination=target, symbol=name)
            if k == 2:
                require(".rodata" in name or ".data.rel.ro" in name, "data reference")
                value = data(node, target, target, addr)
                require(value == data(linked, target, ld, va), "referent")
                ref["value"] = value
                if target == J:
                    for n in range(4):
                        changed = value.copy()
                        changed[n] ^= 1
                        try:
                            check_table(changed)
                        except ValueError:
                            continue
                        raise ValueError("accepted table change")
            elif target == U:
                for img, stub in [(node, target), (linked, ld)]:
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True)
                            == name == "_Unwind_Resume", "PLT")
            elif target == COPY[0]:
                require(import_name(node, target) == name == import_name(linked, ld) == "memcpy", "copy")
            else:
                if k == 9:
                    resolved, tag = INDIRECT[target]
                    require(node.relative()[target] == resolved, "target GOT")
                    ref["resolved"] = resolved
                    ld = linked.relative()[ld]
                else:
                    resolved = target
                    tag = SPECS[target][1] if target in SPECS else OTHER[target]
                require(tag in name and ld in names[name], f"{addr:#x}+{o} {tag} {name}")
                if resolved in OTHER or resolved == 0x176d6c0 or resolved in SPECS:
                    child = extent(node, resolved)
                    live = extent(linked, ld)
                    ref.update(target_size=len(child), linked_size=len(live))
                    # A caller can bind to a differently inlined CGU copy.
                    # Do not imply callee identity from an operand match.
                    if resolved in SPECS:
                        ref["same_extent"] = len(child) == len(live)
            refs.append(ref)
        comparison = match(addr, code, raw, masks)
        for j in range(len(raw)):
            changed = bytearray(raw)
            changed[j] ^= 1
            try:
                match(addr, code, changed, masks)
            except ValueError:
                continue
            raise ValueError(f"accepted {addr+j:#x}")
        rows.append(dict(start=addr, end=addr+len(raw), role=role, symbol=symbol,
                         target_hex=raw.hex(), target_body_sha256=sha(raw),
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         relocations=masks, references=refs, comparison=comparison))
        bodies.extend(code)
    return dict(target_sha256=SHA256, calls=calls, records=rows), bodies.hex()+"\n"
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.binary)
    for filename, value in (("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)):
        path = HERE/filename
        if args.write:
            path.write_text(value)
        require(path.read_text() == value, filename)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "operands, all byte mutations rejected")
