"""Offline RE-001 #3929. Read only node #115 and a prior source-built reference."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import platform
from struct import iter_unpack, unpack_from

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE, END = 0x5d20100, 0x5d2c9f9
OWNER, LEFT, RIGHT = 0x5d23aa0, 0x5d24920, 0x5d249c4
STOP, GAP, TAIL = 0x5d24a6d, 0x5d249be, 0x5d249ba
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def frames(elf):
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    h, raw = hdr['sh_addr'], hdr.data()
    sec = elf.get_section_by_name('.eh_frame')
    va = sec['sh_addr']
    require(raw[:4] == bytes.fromhex('011b033b') and
            unpack_from('<iI', raw, 4) == (va-h-4, 135313), 'header')
    cfi = CallFrameInfo(BytesIO(sec.data()), sec.data_size, va,
                        elf.get_dwarf_info().structs, for_eh_frame=True)
    found = {}
    prev = BASE
    for delta, off in iter_unpack('<ii', raw[12:]):
        pc = h + delta
        if BASE <= pc < END:
            entry = cfi._parse_entry_at(h + off - va)
            end = pc + entry['address_range']
            require(entry['initial_location'] == pc and prev <= pc < end <= END,
                    'FDE location or overlap')
            found[pc] = (end, entry)
            prev = end
    require(len(found) == 132 and prev == END and found[OWNER][0] == 0x5d24241
            and found[LEFT][0] == GAP
            and found[RIGHT][0] == STOP, 'frame bounds')
    return found


def rule(entry, pc, offset):
    row = [r for r in entry.get_decoded().table if r['pc'] <= pc][-1]
    require((row['cfa'].reg, row['cfa'].offset, row[16].type, row[16].arg)
            == (7, offset, 'OFFSET', -8), 'CFA or return slot')


def analyze(code, fdes):
    ins, edges = {}, {}
    for start, (end, entry) in fdes.items():
        cursor = start
        for i in MD.disasm(bytes(code[start-BASE:end-BASE]), start):
            require(i.address == cursor, 'decode hole')
            cursor += i.size
            ins[i.address] = i
            if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL):
                if i.operands[0].type == cs.x86.X86_OP_IMM:
                    dest = i.operands[0].imm
                    if LEFT <= dest < STOP:
                        require(not GAP <= dest < RIGHT, 'edge into gap')
                        edges[i.address] = dest
        require(cursor == end, 'partial decode')
    require(code[GAP-BASE:RIGHT-BASE] == bytes.fromhex('909000000000'), 'gap bytes')
    calls = [p for p in edges if ins[p].mnemonic == 'call']
    require([edges[p] for p in calls] == [LEFT]*11 + [RIGHT]*2, 'caller split')
    require({p: d for p, d in edges.items() if p not in calls}
            == {TAIL: RIGHT, 0x5d24a60: 0x5d249e1}, 'helper branches')

    # Follow the fallthrough arm of the dispatch. Returning calls have net delta 0.
    depth = 0
    for pc, i in ins.items():
        if OWNER <= pc <= calls[-1]:
            if i.group(cs.CS_GRP_JUMP):
                require(pc == OWNER+14 and i.mnemonic == 'jne' and
                        i.operands[0].imm == 0x5d22504, 'dispatch')
            require(not i.group(cs.CS_GRP_RET), 'early return')
            if pc in calls:
                require(depth == 1160, 'caller stack depth')
                rule(fdes[OWNER][1], pc+i.size, depth+8)
            if i.mnemonic == 'push':
                depth += 8
            elif i.mnemonic == 'sub' and i.op_str == 'rsp, 0x458':
                depth += 0x458
            elif not i.group(cs.CS_GRP_CALL):
                require(cs.x86.X86_REG_RSP not in i.regs_access()[1], 'caller RSP')
    # Walk both helper roots, following the backedge once and keeping the
    # original call return address across the unconditional inter-FDE jump.
    pending, seen, exits, stack = [LEFT, RIGHT], set(), [], {}
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        require(pc in ins and LEFT <= pc < STOP, 'helper escape')
        seen.add(pc)
        i = ins[pc]
        rule(fdes[LEFT if pc < RIGHT else RIGHT][1], pc, 8)
        if i.group(cs.CS_GRP_RET):
            exits.append(pc)
            continue
        require(cs.x86.X86_REG_RSP not in i.regs_access()[1], 'helper RSP')
        if 'rsp' in i.op_str:
            stack[pc] = (i.mnemonic, i.op_str)
        if i.group(cs.CS_GRP_JUMP):
            require(pc in edges, 'unknown jump')
            pending.append(edges[pc])
            if i.mnemonic == 'jmp':
                continue
        pending.append(pc+i.size)
    require(stack == {0x5d249dc: ('mov', 'qword ptr [rsp + 8], rsi'),
                      0x5d24a66: ('mov', 'rsi, qword ptr [rsp + 8]')}, 'scratch slot')
    require(exits == [STOP-2] and ins[STOP-2].bytes == b'\xf3\xc3', 'shared return')
    missing = {p for p in ins if LEFT <= p < STOP} - seen
    require(missing == {TAIL+2} and ins[TAIL+2].bytes == b'\xf3\xc3', 'skipped return')
    return edges, len(ins), sum(ins[p].size for p in seen)


def main():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha256(data).hexdigest() == SHA, 'artifact')
    elf = ELFFile(BytesIO(data))
    t = elf.get_section_by_name('.text')
    pos = t['sh_offset'] + BASE - t['sh_addr']
    code = data[pos:pos+END-BASE]
    fdes = frames(elf)
    edges, count, reached = analyze(code, fdes)
    ref = (Path(__file__).resolve().parent.parent /
           'RE-002-node115-blst-portable-link/linked-code.bin').read_bytes()[:END-BASE]
    require(sha256(ref).hexdigest() ==
            'c31144f5f3389c4ace5a09205a0c82c9db434ad0269e51615aa66d3acfc05419'
            and ref == code, 'linked reference')
    print('RE-001 #3929 node115', SHA, flush=True)
    print('Python', platform.python_version(), 'Capstone', cs.__version__, 'pyelftools', elftools.__version__, flush=True)
    print(f'linked equal={len(code)} masks=0 FDEs={len(fdes)} instructions={count}', flush=True)
    for p in (OWNER, LEFT, RIGHT):
        end, entry = fdes[p]
        print(f'FDE section+{entry.offset:#x} [{p:#x},{end:#x})', flush=True)
    for p, d in edges.items():
        print(f'{p:#x} -> {d:#x}', flush=True)
    print(f'CFG reached={reached} skipped_ret=2 gap={code[GAP-BASE:RIGHT-BASE].hex()}', flush=True)
    print('caller CFA=rsp+1168 helper CFA=rsp+8 RA=CFA-8 scratch=helper_rsp+8', flush=True)
    # Replace the first DW_CFA_nop after the empty augmentation with
    # DW_CFA_def_cfa_offset 16 in a private copy of the right FDE.
    off = elf.get_section_by_name('.eh_frame')['sh_offset'] + fdes[RIGHT][1].offset + 17
    damaged = bytearray(data)
    require(damaged[off:off+2] == b'\0\0', 'CFI input')
    damaged[off:off+2] = bytes([0x0e, 16])
    try:
        analyze(code, frames(ELFFile(BytesIO(damaged))))
    except ValueError as exc:
        require(str(exc) == 'CFA or return slot', str(exc))
        print(f'rejected file+{off:#x}=0e10 ({exc})', flush=True)
    else:
        raise ValueError('accepted corrupt CFI')

    for pc, byte, reason in [(TAIL+1, 4, 'edge into gap'), (GAP+2, 1, 'gap bytes'),
                             (0x5d249e0, 16, 'scratch slot')]:
        bad = bytearray(code)
        bad[pc-BASE] = byte
        try:
            analyze(bad, fdes)
        except ValueError as exc:
            require(str(exc) == reason, str(exc))
            print(f'rejected {pc:#x}={byte:#04x} ({exc})', flush=True)
        else:
            raise ValueError('accepted corruption')


if __name__ == '__main__':
    main()
