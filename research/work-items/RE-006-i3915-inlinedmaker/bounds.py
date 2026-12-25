"""Target FDE bounds, disassembly, roots, indirect slots, CFG and LSDA landing edges."""
from elftools.elf.elffile import ELFFile

from codegen import raw, dis, digest, reg
from replay import PATHS, x, MEMCPY, eh_frame_records, decode_lsda

ROOTS = [
    (0x23ebea0, 0x23ecf75, 0x23ed07b),
    (0x5901dd0, 0x5902f5b, 0x590306b),
    (0x5909b30, 0x590acbb, 0x590adcb),
]
SIZES = [(4188, 696, 38), (949, 194, 8), (2415, 445, 35), (1048, 234, 9)]
SLOTS = {
    0x64e4e80: 0x44895f0, 0x64e5ae8: 0x421a520, 0x64e5b18: 0x4487fa0,
    0x64e5b20: 0x447fe90, 0x64e4f70: 0x4486790, 0x64df498: 0x141e264,
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
    0x64df6a0: 0x1680c30, 0x64df830: 0x1680c10, 0x64df9f0: 0x5c87d50,
}
DATA = {
    0x648b990: 24, 0x63fe278: 24, 0x642f8e8: 24, 0x64b65a0: 24,
    0x648c5f8: 32, 0x63fe250: 40, 0x64f01c0: 32, 0x64f01d8: 4,
    0x4553c0: 16, 0x7d3212: 43,
}


def describe(img, addr):
    start, end = img.exact_fde(addr)
    code = raw(img, start, end - start)
    return dict(va=hex(start), end=hex(end), file_offset=hex(img.offset(start)),
                length=end - start, sha256=digest(code))


def data_links(img):
    details = {}
    rel = img.relative()
    for va, n in DATA.items():
        blob = raw(img, va, n)
        item = dict(file_offset=hex(img.offset(va)), raw=blob.hex(),
                    relative={hex(i): hex(rel[va+i]) for i in range(0, n, 8) if va+i in rel})
        if n == 24:
            item['location'] = img.location(va, rel)
        if va == 0x7d3212:
            item['message'] = blob.decode()
        details[hex(va)] = item
    assert img.location(0x642f8e8, rel) == img.location(0x64b65a0, rel) == (
        'l1/src/book/book/impl_insert_order.rs', 744, 91)
    assert img.location(0x648b990, rel) == ('l1/src/dex_registry/clearinghouses.rs', 11, 29)
    assert rel[0x648c5f8] == 0x44e0810 and raw(img, 0x4553c0, 16) == bytes(16)
    assert raw(img, 0x64f01d8, 4) == (3).to_bytes(4, 'little')
    return details


def dynamic(img):
    items = {}
    with x.BINARY.open('rb') as f:
        e = ELFFile(f)
        dyn = e.get_section_by_name('.dynsym')
        for slot, kind, addend, sym in img.relocations():
            if slot == MEMCPY:
                assert kind == 6 and dyn.get_symbol(sym).name == 'memcpy'
                items[hex(slot)] = [kind, sym, 'memcpy']
            if slot in SLOTS:
                assert (kind, sym, addend) == (8, 0, SLOTS[slot])
                items[hex(slot)] = [kind, sym, hex(addend)]
        assert len(items) == len(SLOTS) + 1
        plt = dis(raw(img, 0x63f0a50, 6), 0x63f0a50)[0]
        assert plt.mnemonic == 'jmp' and plt.operands[0].mem.base == reg.X86_REG_RIP
        slot = plt.address + plt.size + plt.disp
        r, = [r for r in e.get_section_by_name('.rela.plt').iter_relocations()
              if r['r_offset'] == slot]
        assert r['r_info_type'] == 7 and dyn.get_symbol(r['r_info_sym']).name == '_Unwind_Resume'
        items[hex(slot)] = [7, r['r_info_sym'], '_Unwind_Resume', hex(plt.address)]
    return items


def code_rows(img, start):
    return dis(raw(img, start, img.exact_fde(start)[1] - start), start)


def is_call(row, dest):
    return (row.mnemonic == 'call' and row.operands[0].type == reg.X86_OP_IMM and
            row.operands[0].imm == dest)


def roots(img, idx):
    root, a, b = ROOTS[idx]
    entry = PATHS[idx][0]
    calls = [r.address for r in code_rows(img, root) if is_call(r, entry)]
    assert calls == [a, b]
    return dict(**describe(img, root), calls=[hex(v) for v in calls])


def bound_tables(img):
    starts = {v for path in PATHS for v in path[:2]}
    fdes = [r for r in eh_frame_records(img.blob, img.sections)[1] if r['start'] in starts]
    assert len(fdes) == len(starts)
    section = img.named['.gcc_except_table']
    blob = raw(img, section['address'], section['size'])
    unwind, addresses = {}, {}
    for r in fdes:
        start = r['start']
        addresses[start] = {k: hex(v) if v is not None else None for k, v in r.items()}
        if r['lsda'] is not None:
            unwind[start] = decode_lsda(blob, r['lsda'], section['address'])
    assert set(unwind) == {r[0] for r in PATHS}
    return addresses, unwind


def callsite(start, sites, addr):
    if not sites:
        return None
    for site in sites['call_sites']:
        if 0 <= addr - start - site['start_offset'] < site['byte_length']:
            dest = int(site['landing_pad'], 16)
            return hex(start + dest) if dest else None
    return None


def summarize(img, rows, idx, leg, fdes, tables, normal, stress):
    entry = PATHS[idx][leg]
    meta = describe(img, entry)
    assert rows[0].address == entry
    offsets = {r.address for r in rows}
    edges, calls, refs = [], [], []
    helpers, pads, indirect = set(), set(), None
    sites = tables.get(entry)
    if sites:
        for site in sites['call_sites']:
            offset = int(site['landing_pad'], 16)
            if offset:
                assert entry + offset in offsets
                pads.add(entry + offset)
    for i in rows:
        a = i.address
        if i.mnemonic.startswith('j'):
            assert i.operands[0].type == reg.X86_OP_IMM
            dest = i.operands[0].imm
            assert dest in offsets
            if i.mnemonic == 'jmp':
                edges.append([hex(a), 'jmp', hex(dest), normal.rows[a], stress.rows[a]])
            else:
                nxt = a + i.size
                assert nxt in offsets
                counts = [[r.edges[a, dest], r.edges[a, nxt]] for r in (normal, stress)]
                assert sum(counts[0]) == normal.rows[a] and sum(counts[1]) == stress.rows[a]
                edges.append([hex(a), i.mnemonic, hex(dest), hex(nxt), *counts])
        if i.mnemonic == 'call':
            source = None
            op = i.operands[0]
            if op.type == reg.X86_OP_IMM:
                dest = op.imm
            else:
                if op.type == reg.X86_OP_REG:
                    assert op.reg == reg.X86_REG_R15 and indirect is not None
                    slot = MEMCPY
                    source = hex(indirect)
                else:
                    assert op.type == reg.X86_OP_MEM and op.mem.base == reg.X86_REG_RIP
                    slot = a + i.size + i.disp
                    source = hex(slot)
                dest = SLOTS[slot] if slot != MEMCPY else 'memcpy'
            if isinstance(dest, int) and dest != 0x63f0a50:
                helpers.add(dest)
            calls.append([hex(a), i.op_str, source, hex(dest) if isinstance(dest, int) else dest,
                          callsite(entry, sites, a), normal.called[a], stress.called[a]])
        elif any(o.type == reg.X86_OP_MEM and o.mem.base == reg.X86_REG_RIP for o in i.operands):
            dest = a + i.size + i.disp
            assert dest in DATA or dest == MEMCPY
            if dest == MEMCPY:
                assert i.mnemonic == 'mov' and i.operands[0].reg == reg.X86_REG_R15
                indirect = a
            refs.append([hex(a), hex(dest)])
    assert (meta['length'], len(rows), len(calls)) == SIZES[2 * int(idx > 0) + leg]
    assert set(c[0] for c in calls if c[5] > 0) == {hex(a) for a in normal.called if a in offsets}
    miss = sorted(offsets - set(normal.rows))
    miss_after = sorted(set(miss) - set(stress.rows))
    conditions = [e for e in edges if e[1] != 'jmp']
    both = sum(all(e[-2]) for e in conditions)
    both_after = sum(all(n+s for n, s in zip(*e[-2:])) for e in conditions)
    print(hex(entry), f"{len(rows)-len(miss)}/{len(rows)} instructions, "
          f"{both}/{len(conditions)} jcc both outcomes,"
          f" incl. synthetic {len(rows)-len(miss_after)}/{len(rows)} and {both_after}/{len(conditions)}")
    print('remaining instruction addresses', ' '.join(hex(a) for a in miss_after) or 'none')
    meta.update(fde=fdes[entry], lsda=sites, instructions=len(rows), calls=calls, jumps=edges,
                data=refs, misses=[hex(a) for a in miss], remaining=[hex(a) for a in miss_after],
                landing_pads=[hex(a) for a in sorted(pads)])
    return meta, helpers


def field_differences(img):
    """Account for every differing byte between the two timed instantiations."""
    reports = {}
    for idx, key in enumerate(('step', 'constructor', 'priority')):
        left, right = PATHS[1][idx], PATHS[2][idx]
        a, b = code_rows(img, left), code_rows(img, right)
        assert len(a) == len(b)
        differences = []
        shifts = 0
        for i, j in zip(a, b):
            assert i.address-left == j.address-right and i.size == j.size
            if i.bytes == j.bytes:
                continue
            changed = [k for k in range(i.size) if i.bytes[k] != j.bytes[k]]
            assert i.mnemonic == j.mnemonic
            if any(o.type == reg.X86_OP_MEM and o.mem.base == reg.X86_REG_RIP for o in i.operands):
                kind = 'rip'
                x0, x1 = i.address+i.size+i.disp, j.address+j.size+j.disp
                field = i.disp_offset
            elif i.mnemonic == 'call':
                kind = 'call'
                x0, x1 = i.operands[0].imm, j.operands[0].imm
                field = i.imm_offset
            else:
                kind = 'layout'
                shifts += 1
                if i.imm_offset:
                    x0, x1 = i.operands[1].imm, j.operands[1].imm
                    field = i.imm_offset
                else:
                    x0, x1 = i.disp, j.disp
                    field = i.disp_offset
                assert x0 in (0x7c8, 0x7d0, 0x7d8, 0xb9a) and x1-x0 == 0xb70
            assert field and all(field <= k < field+4 for k in changed)
            differences.append([hex(i.address), hex(j.address), kind, hex(x0), hex(x1), changed])
        assert shifts == (5, 0, 2)[idx]
        reports[key] = differences
    return reports
