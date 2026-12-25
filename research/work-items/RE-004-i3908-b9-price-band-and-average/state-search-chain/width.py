
assert witness(0x420528b, "call") == search == 0x455cb20
assert witness(0x3c4322c, "call") == 0x4556c50
for addr, record, width, sites in [
    (search, wide, 8, [0x455cb90, 0x455cc00]),
    (0x4556c50, deque, 4, [0x4556cc0, 0x4556d30]),
]:
    rows = {i.address: i for i in md.disasm(record[1], addr)}
    for site in sites:
        ins = rows[site]
        prev, = [i for i in rows.values() if i.address+i.size == site]
        mem = ins.operands[0]
        expr = prev.operands[1].mem
        assert ins.mnemonic == "cmp" and mem.size == width and mem.mem.scale == 8
        assert prev.mnemonic == "lea" and prev.operands[0].reg == mem.mem.index
        assert expr.base == expr.index and expr.scale == 8 and expr.disp == mem.mem.disp == 0
        print(hex(site), "key bytes", width, "stride", (1+expr.scale)*mem.mem.scale)
    other = deque if width == 8 else wide
    call = state if width == 8 else resolver
    edge = call[2][0 if width == 8 else 2]
    assert edge[3] == record[0] and edge[3] != other[0]
    assert im.get(addr, len(record[1])) != other[1][:len(record[1])]
    print("rejected wrong specialization", other[0])
    caller, wrong = (0x42051d0, 0x4556c50) if width == 8 else (0x3c43150, search)
    off, kind, add = edge[:3]
    assert (kind, add) == (4, -4)
    actual = im.get(caller+off, 4)
    swapped = struct.pack("<i", wrong+add-caller-off)
    assert actual == struct.pack("<i", addr+add-caller-off) and actual != swapped
    print("field", hex(caller+off), actual.hex(), "rejected swap", swapped.hex())
