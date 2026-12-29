"""Check the unwind record, relocations, jump table(s), and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2ba84b0, 10724
TABLE, TABLE_SIZE = 0x608ebc, 404
HDR_OFF, FDE_OFF = 0x4972c, 0xdb780
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "63432b11b42f6ac4fd678efbb6ffc101c253f14f0af618a4f7f721488cf2d020"
WINDOW = "f90087b092d5bc31b5a1805daf05c9a62387f5ac292e718d7578961527d75ec7"
JUMPS = "1a0a3af69116626411edec8dd5077364d8c84a5acc7aa5f98aaf16e4d9061678"

SUBTABLES = [(0, 50, 'len 2..=51'), (200, 15, 'len-3/inner subtable 1'), (260, 18, 'inner subtable 2'), (332, 18, 'inner subtable 3')]
TEXT_RELAS = [(16, '.rodata.target_fn', 6327996, -4), (2489, '.rodata.target_fn', 6327996, 196), (3190, '.rodata.target_fn', 6327996, 328), (3789, '.rodata.target_fn', 6327996, 256)]
JT_ADDENDS = [29, 2475, 3398, 2337, 70, 2403, 78, 3682, 2135, 2245, 94, 3059, 2905, 4071, 110, 1432, 1250, 4469, 3244, 3514, 4255, 3855, 151, 1939, 4714, 356, 1663, 162, 980, 2645, 174, 656, 182, 186, 5536, 194, 198, 202, 206, 210, 214, 218, 222, 226, 230, 234, 238, 242, 246, 5080, 2502, 58, 62, 66, 9241, 9218, 78, 82, 9284, 90, 94, 98, 102, 106, 9347, 3802, 58, 8740, 66, 70, 74, 78, 82, 86, 90, 94, 98, 102, 106, 8561, 114, 118, 9039, 3203, 58, 9523, 66, 70, 74, 78, 82, 9931, 90, 94, 98, 10134, 106, 10339, 9378, 118, 9780]
ACCEPTED_NAMES = [('locus', 0), ('perp_dexs', 1), ('spot_books', 2), ('agent_tracker', 3), ('funding_distribute_guard', 4), ('funding_update_guard', 5), ('sub_account_tracker', 6), ('allowed_liquidators', 7), ('bridge2', 8), ('staking', 9), ('c_staking', 10), ('funding_err_dur_guard', 11), ('max_order_distance_from_anchor', 12), ('scheduled_freeze_height', 13), ('cancel_aggressive_orders_at_open_interest_cap_guard', 14), ('last_hlp_cancel_time', 15), ('post_only_until_time', 16), ('post_only_until_height', 17), ('spot_twap_tracker', 18), ('user_to_display_name', 19), ('book_empty_user_states_pruning_guard', 20), ('user_to_scheduled_cancel', 21), ('hyperliquidity', 22), ('spot_disabled', 23), ('prune_agent_idx', 24), ('max_hlp_withdraw_fraction_per_day', 25), ('hlp_start_of_day_account_value', 26), ('pvs', 27), ('register_token_gas_auction', 28), ('perp_deploy_gas_auction', 29), ('spot_pair_deploy_gas_auction', 30), ('hyper_evm', 31), ('vtg', 32), ('begin_block_logic_guard', 33), ('user_to_evm_state', 34), ('multi_sig_tracker', 35), ('reserve_accumulators', 36), ('partial_liquidation_cooldown', 37), ('evm_enabled', 38), ('validator_l1_vote_tracker', 39), ('staking_link_tracker', 40), ('action_delayer', 41), ('default_hip3_limits', 42), ('default_perp_dex_limits', 42), ('hip3_stale_mark_px_guard', 43), ('disabled_precompiles', 44), ('lvt', 45), ('hip3_isolated_only', 46), ('hip3_no_cross', 46), ('initial_usdc_evm_system_balance', 47), ('validator_l1_stream_tracker', 48), ('user_to_evm_to_l1_wei_remaining', 49), ('dex_abstraction_enabled', 50), ('hil', 51), ('oh', 52), ('pt', 53), ('pmi', 54), ('pmn', 55), ('lhvt', 56), ('advt', 57), ('msc', 58)]
IGNORE_CODE = 59
TAMPER_CONTROLS = [
    (0x22, "first-byte dispatch literal"),
    (0x10, "PC32 displacement"),
]


def string(table, offset):
    return table[offset:table.index(b"\0", offset)].decode()


class Elf:
    """Only little-endian x86-64 ELF and the sections used below."""

    def __init__(self, path, kind):
        self.data = Path(path).read_bytes()
        assert self.data[:6] == b"\x7fELF\x02\x01"
        assert unpack_from("<HH", self.data, 16) == (kind, 62)
        offset, = unpack_from("<Q", self.data, 40)
        size, count, names = unpack_from("<HHH", self.data, 58)
        assert size == 64 and 0 < names < count
        self.sections = list(iter_unpack("<IIQQQQIIQQ", self.data[offset:offset+size*count]))
        table = self.section(names)
        self.names = [string(table, s[0]) for s in self.sections]

    def section(self, index):
        if isinstance(index, str):
            index = self.names.index(index)
        offset, size = self.sections[index][4:6]
        result = self.data[offset:offset+size]
        assert len(result) == size
        return result

    def base(self, name):
        return self.sections[self.names.index(name)][3]

    def read(self, name, va, size):
        _, kind, flags, base, offset, length, *_ = self.sections[self.names.index(name)]
        assert flags & 2 and kind != 8 and base <= va and va + size <= base + length
        start = offset + va - base
        return self.data[start:start+size]

    def symbols(self):
        table = self.names.index(".symtab")
        header = self.sections[table]
        assert header[1] == 2 and header[9] == 24
        strings = self.section(header[6])
        for name, info, _, section, value, size in iter_unpack("<IBBHQQ", self.section(table)):
            label = self.names[section] if info & 15 == 3 else string(strings, name)
            yield label, info, section, value, size

    def relas(self, name, symbols):
        index = self.names.index(name)
        header = self.sections[index]
        assert header[1] == 4 and header[9] == 24
        assert header[6] == self.names.index(".symtab")
        assert header[7] == self.names.index(name[5:])
        for offset, info, addend in iter_unpack("<QQq", self.section(index)):
            yield offset, info & 0xffffffff, symbols[info >> 32], addend


def pc32(buf, base, rela, offset, symbol, address, addend):
    field, kind, target, adjustment = rela
    assert (field, kind, target, adjustment) == (offset, 2, symbol, addend)
    assert buf[field:field+4] == bytes(4)
    pack_into("<i", buf, field, address + adjustment - (base + field))


def verify_frames(node, obj, symbols, text_symbol):
    header = node.section(".eh_frame_hdr")
    base = node.base(".eh_frame_hdr")
    eh = node.base(".eh_frame")
    assert header[:4] == bytes.fromhex("011b033b")
    delta, count = unpack_from("<iI", header, 4)
    assert base + 4 + delta == eh and len(header) == 12 + 8 * count
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == count and list(frames) == sorted(frames)
    fde = frames[START]
    assert fde == eh + FDE_OFF
    assert unpack_from("<ii", header, HDR_OFF) == (START - base, fde - base)

    linked = node.read(".eh_frame", fde, 20)
    length, distance, pc_delta, extent, aug = unpack_from("<IIiIB", linked)
    assert length == 16 and fde + 4 - distance == eh
    assert (fde + 8 + pc_delta, extent, aug) == (START, SIZE, 0)
    assert linked[17:] == bytes(3)
    cie = node.read(".eh_frame", eh, 24)
    assert unpack_from("<II", cie) == (20, 0)
    assert cie[8:17] == b"\x01zR\0\x01\x78\x10\x01\x1b"

    assert not any(name.startswith(".gcc_except_table") for name in obj.names)
    local = bytearray(obj.section(".eh_frame"))
    assert len(local) == 48 and local[:24] == cie
    assert unpack_from("<II", local, 24) == (20, 28)
    rela, = obj.relas(".rela.eh_frame", symbols)
    pc32(local, fde - 24, rela, 0x20, text_symbol, START, 0)
    assert local[32:44] == linked[8:]
    assert local[44:] == bytes(4)
    print(f"FDE .eh_frame+{fde-eh:#x} [{START:#x}, {START+extent:#x}), {extent} bytes")
    print("Matching zR CIE and FDE instructions, four extra zero padding bytes in object")
    print("No LSDA or .gcc_except_table in target codegen unit")


def place(node, obj, reference):
    assert len(set(obj.names)) == len(obj.names)
    assert sorted(name for name, s in zip(obj.names, obj.sections) if s[1] in (4, 9)) == [
        ".rela.eh_frame", ".rela" + RODATA, ".rela" + TEXT]
    symbols = list(obj.symbols())
    text = obj.names.index(TEXT)
    rodata = obj.names.index(RODATA)
    assert obj.sections[text][1:3] == (1, 6)
    assert obj.sections[rodata][1:3] == (1, 2)
    assert [s for s in symbols if s[0] == "target_fn"] == [("target_fn", 0x12, text, 0, SIZE)]
    text_symbol = (TEXT, 3, text, 0, 0)
    table_symbol = (RODATA, 3, rodata, 0, 0)
    verify_frames(node, obj, symbols, text_symbol)

    raw = obj.section(TEXT)
    assert len(raw) == SIZE and sha256(raw).hexdigest() == RAW
    diffs = [i for i, (a, b) in enumerate(zip(raw, reference, strict=True)) if a != b]
    rela_span = sorted(off + j for off, _, _, _ in TEXT_RELAS for j in range(4))
    assert set(diffs).issubset(set(rela_span))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {len(diffs)}/{SIZE} differing bytes")
    code = bytearray(raw)
    t_relas = list(obj.relas(".rela" + TEXT, symbols))
    assert len(t_relas) == len(TEXT_RELAS)
    for rela, (off, _, sym_va, addend) in zip(t_relas, TEXT_RELAS, strict=True):
        pc32(code, START, rela, off, table_symbol, sym_va, addend)

    table = bytearray(obj.section(RODATA))
    assert len(table) == TABLE_SIZE and table == bytes(TABLE_SIZE)
    relas = list(obj.relas(".rela" + RODATA, symbols))
    assert len(relas) == len(JT_ADDENDS) == TABLE_SIZE // 4
    for index, (rela, addend) in enumerate(zip(relas, JT_ADDENDS, strict=True)):
        pc32(table, TABLE, rela, 4 * index, text_symbol, START, addend)
    for sub_off, slots, _ in SUBTABLES:
        sub_va = TABLE + sub_off
        for i in range(slots):
            delta, = unpack_from("<i", table, sub_off + 4 * i)
            dest = sub_va + delta
            assert START <= dest < START + SIZE, (sub_off, i, hex(dest))
    print(f"Placed {len(TEXT_RELAS)} text, {len(JT_ADDENDS)} jump table and 1 unwind PC32 fields in memory")
    return bytes(code), bytes(table)


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    reference = node.read(".text", START, SIZE)
    jumps = node.read(".rodata", TABLE, TABLE_SIZE)
    assert sha256(reference).hexdigest() == WINDOW and sha256(jumps).hexdigest() == JUMPS
    path, = sys.argv[2:]
    placed, table = place(node, Elf(path, 1), reference)
    require_match(placed, reference)
    require_match(table, jumps)
    print(f"Verified {len(JT_ADDENDS)} destinations across {len(SUBTABLES)} jump table(s) at {TABLE:#x} with 0/{len(table)} differing jump table bytes")
    print(f"Jump table SHA-256 {sha256(table).hexdigest()}")
    print(f"Accepted {len(ACCEPTED_NAMES)} field names/aliases -> tag 9, default -> (9, {IGNORE_CODE})")
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in TAMPER_CONTROLS:
        damaged = bytearray(placed)
        damaged[field] ^= 1
        try:
            require_match(damaged, reference)
        except ValueError as error:
            assert error.args == ([field],)
        else:
            raise AssertionError(f"accepted corruption at +{field:#x}")
        print(f"Rejected one-byte {label} corruption at +{field:#x}")


if __name__ == "__main__":
    main()
