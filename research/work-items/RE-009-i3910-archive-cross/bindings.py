"""Static #115 bindings. These hypotheses are checked against the ELF at replay."""
import struct
import capstone
from extract import private, require, only

PC = dict(route=0x5B57860, height=0x57C49F0, place=0x57C5120, block=0x5828A30,
          outer_drop=0x5B222F0, inner_drop=0x57E3180, tracker=0x51EB190, key=0x57C48F0,
          prefix=0x57C4620, concat=0x5B3DF10, key_drop=0x57D8780, encode=0x5AF60D0,
          io=0x57E1970, journal=0x4E3A980, line=0x50E4C70, submit=0x58287C0,
          height_journal=0x4E3C1E0, place_journal=0x4E3AB60,
          height_line=0x50DFA20, place_line=0x50E32A0, json=0x5AF62F0)
# Caller and block destinations from RE-009-i3910-archive-forward and archive-private.
# Only the observed 32-bit PC-relative forms are accepted. Keys are symbol fragments
# in the inferred Rust v0 names, or whole C function names.
DIRECT = {
    "10projection4send": 0x4E39E40, "10projection7resolve": 0x5ADFC70,
    "10projection5cache": 0x43CCD70, "8Timespec3now": 0x5C842E0,
    "_Unwind_Resume": 0x63F0A50, "21do_reserve_and_handle": 0x5963A10,
    "13write_map_len": 0x57CE100, "15write_array_len": 0x57CEBA0,
    "9write_str": 0x57CF860, "10m_evmblock8EvmBlock": 0x5AF7A60,
    "9m_receipt7Receipt": 0x52D95A0, "10m_systemtx8SystemTx": 0x527D2D0,
    "7m_l1map": 0x4DAA4E0, "10FixedBytesKj14_": 0x4E2E850,
    "14serialize_none": 0x52F0080, "7records5LinerE": 0x4E507B0,
    "5Liner4file": 0x14C3950, "9flush_buf": 0x1533E80, "3std2io5error5Error": 0x14C4D00,
}
GOT = {
    "3Utc3now": (0x64E0990, 0x1629690),
    "panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "raw_vec12handle_error": (0x64DF498, 0x141E264),
    "15from_utf8_lossy": (0x64DF640, 0x141CA00),
    "11begin_panic": (0x64E0D10, 0x5C75B60),
    "24panic_const_add_overflow": (0x64DF520, 0x1681DA0),
    "rocksdb_writebatch_create": (0x64E7390, 0x5D34A00),
    "rocksdb_writebatch_put": (0x64E7398, 0x5D34A50),
    "rocksdb_writebatch_destroy": (0x64E6F80, 0x5D3A910),
    "rocksdb_writeoptions_create": (0x64E6F70, 0x5D34D60),
    "rocksdb_writeoptions_destroy": (0x64E6F88, 0x5D34DA0),
    "rocksdb_write": (0x64E6F78, 0x5D34410),
    "6Writer6rolled": (0x64E0F80, 0x1546570), "5Liner3new": (0x64E0020, 0x14C3B30),
    "7metrics5FLUSH": (0x64E0F88, 0x64FFE50),
}
# Names, lengths and addresses in RE-011-evm-archive-rmp-5af60d0.
KEYS = {
    127: (0x93EA3B, b"block"), 196: (0x459188, b"receipts"),
    264: (0x93EA40, b"system_txs"), 332: (0x93EA4A, b"read_precompile_calls"),
    392: (0x93EA5F, b"highest_precompile_address"),
}
EDGES = {
    "route": dict(height=1, place=1, block=1, outer_drop=1),
    "height": dict(submit=1, height_journal=1), "place": dict(submit=1, place_journal=1),
    "height_journal": dict(height_line=1), "place_journal": dict(place_line=1),
    "line": dict(json=1),
    "block": dict(tracker=1, key=1, journal=1, encode=2, io=1, submit=1, inner_drop=2),
    "tracker": dict(key=1, prefix=1), "key": dict(prefix=1, concat=1, key_drop=1),
    "prefix": dict(concat=1, key_drop=1), "journal": dict(line=1),
}
TOKENS = {
    "height_journal": "6Writer5write", "place_journal": "6Writer5write",
    "height_line": "7records3put", "place_line": "7records3put", "json": "9serialize",
    "height": "10put_height", "place": "9put_place", "block": "9put_block",
    "outer_drop": "13drop_in_place", "inner_drop": "13drop_in_place",
    "tracker": "14or_insert_with", "key": "7row_key", "prefix": "10row_prefix",
    "journal": "6Writer5write", "line": "7records3put", "encode": "9serialize",
    "submit": "DBWithThreadModeInnerE5write", "io": "3std2io5error5Error",
    "concat": "6concat", "key_drop": "13drop_in_place",
}


def native(image, label):
    a = PC[label]
    return image.body(a, image.fdes[a]["end"] - a)


def token_in(symbol, part):
    if part.startswith(("_", "rocksdb_")):
        return symbol == part
    return symbol.startswith(("_R", "_ZN")) and part in symbol


def check_roots(image):
    # Check PLT, dynamic imports and referenced data independently of the caller.
    private.support_data(image)
    require(private.unwind_plt(image) == DIRECT["_Unwind_Resume"], "PLT")
    for label, (slot, target) in GOT.items():
        require(image.slots.get(slot) == hex(target), f"RELATIVE slot {label}")
        if label != "7metrics5FLUSH":
            require(target in image.fdes, f"GOT function {label}")
    for a in DIRECT.values():
        require(a in image.fdes or a == 0x63F0A50, "destination is missing an FDE")
    for addr, name in KEYS.values():
        at = image._offset(".rodata", addr)
        require(image.data[at:at+len(name)] == name, "native field spelling")


def bind(label, r):
    off, symbol, kind = r["offset"], r["symbol"], r["kind"]
    if "to" in r:
        require(kind == 4 and r["to"] in EDGES[label] and TOKENS[r["to"]] in symbol,
                "incompatible child symbol")
        return PC[r["to"]]
    if kind == 2:
        if label == "encode":
            return KEYS[off][0]
        if label == "concat":
            require(off == 0x15C, "concat Location")
            return 0x64BCAE8
        require(label == "submit", "unknown PC32")
        return {0x122: 0x94440F, 0x129: 0x64C0F18}[off]
    if kind == 9 and symbol in private.IMPORTS:
        return private.IMPORTS[symbol]
    if kind == 9:
        return only((dest[0] for key, dest in GOT.items() if token_in(symbol, key)), symbol)
    require(kind == 4, "unknown relocation")
    return only((addr for key, addr in DIRECT.items() if token_in(symbol, key)), symbol)


def decoded_fields(body, base):
    # Full disassembly from the FDE start. No branch displacement inside the
    # function is eligible for masking or placement.
    ins = list(private.MD.disasm(body, base))
    require(sum(i.size for i in ins) == len(body), "partial disassembly")
    fields = {}
    for i in ins:
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == capstone.CS_OP_IMM:
            dest = i.operands[0].imm
            if base <= dest < base + len(body):
                continue
            require(i.imm_size == 4, "near jump width")
            fields[i.address - base + i.imm_offset] = (i.address, dest, 4)
        elif any(o.type == capstone.CS_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                 for o in i.operands):
            require(i.disp_size == 4, "RIP width")
            kind = 2 if i.mnemonic == "lea" else 9
            fields[i.address - base + i.disp_offset] = (i.address, i.address + i.size + i.disp, kind)
    return fields


def place(image, label, entity):
    # Only invoked for complete windows of equal length. Addresses come from the
    # maps above, never from reading the bytes to fill.
    base = PC[label]
    code = bytearray.fromhex(entity["code"])
    target = native(image, label)
    observed = decoded_fields(target, base)
    rel = entity["relocations"]
    require(len(code) == len(target) and {r["offset"] for r in rel} == set(observed), "field set")
    rows = []
    for r in rel:
        off = r["offset"]
        require((r["width"], r["addend"]) == (4, -4) and code[off:off+4] == bytes(4), "RELA")
        addr = bind(label, r)
        site, actual, kind = observed[off]
        require((addr, r["kind"]) == (actual, kind), f"{label} at {site:#x}")
        struct.pack_into("<i", code, off, addr - 4 - (base + off))
        rows.append(dict(site=hex(site), offset=off, destination=hex(addr)))
    require(code == target, f"placed {label} differs")
    return bytes(code), rows
