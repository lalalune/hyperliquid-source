"""Static load/store slice of the #115 daily fee selector ABI, RE-004 #3913."""

from census import ROOT, BRIDGE, cs, extract, target


def trace(read, base, from_object):
    # Use only selected transfers. Supply concrete, disjoint scratch addresses
    # to link the four frames without requiring an allocator or a worker pool.
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    def ins(at):
        return next(md.disasm(read(at, 15), at, 1))

    def frame_size(start):
        seq = list(md.disasm(read(start, 17), start))
        if not ([i.mnemonic for i in seq] == ['push']*6 + ['sub']):
            raise AssertionError()
        if not (seq[-1].op_str.startswith('rsp, ')):
            raise AssertionError()
        return 8 + 6*8 + seq[-1].operands[1].imm

    reg = {'rsp': 0x10000, 'rcx': 'rolling total', 'rbx': 'exchange'}
    mem = {0x1002c: 'date', 0x100a0: 'tag', 0x100a8: 'supply'}

    def transfer(at):
        i = ins(at)
        if not (i.mnemonic in ('mov', 'lea')):
            raise AssertionError()
        dst, src = i.operands
        def address(op):
            if not (op.type == cs.CS_OP_MEM and not op.mem.index):
                raise AssertionError()
            return reg[i.reg_name(op.mem.base)] + op.mem.disp
        if src.type == cs.CS_OP_REG:
            v = reg[i.reg_name(src.reg)]
        elif i.mnemonic == 'lea':
            v = address(src)
        else:
            v = mem[address(src)]
            if not (src.size == (4 if v == 'date' else 8)):
                raise AssertionError()
        if dst.type == cs.CS_OP_REG:
            reg[i.reg_name(dst.reg)] = v
        else:
            if not (dst.size == (4 if v == 'date' else 8)):
                raise AssertionError()
            mem[address(dst)] = v

    for a in (0x54c7dff, 0x54c7e0c, 0x54c7e14, 0x54c7e19, 0x54c7e21, 0x54c7e29,
              0x54c7e31, 0x54c7e39, 0x54c7e4f, 0x54c7e57, 0x54c7e64):
        transfer(a)
    if not (ins(0x54c7e6c).op_str == '0x5b33d50'):
        raise AssertionError()
    reg['rsp'] = 0x8000
    for a in (0x5b33d87, 0x5b33d8b, 0x5b33dc1):
        transfer(a)
    if not ([i.mnemonic+' '+i.op_str for i in md.disasm(read(0x5b33dfc,11),0x5b33dfc)] == [
        'push r11', 'push r10', 'push r14', 'call 0x5b359e0']):
        raise AssertionError()
    # Incoming second stack word points at the collector's reference slot.
    arg = reg['r10']
    reg = {'rsp': 0x6000}
    mem[reg['rsp']+frame_size(base)+8] = arg
    if from_object:
        offsets = [0x5e,0x66,0x69,0xe5,0xed,0x10b,0x10f,0x113,0x115,0x118,0x11c,0x11f,0x123]
    else:
        offsets = [0x56,0x5e,0x136,0x13a,0x13e,0x140,0x144,0x147,0x14b,0x14e,0x152]
    for off in offsets:
        transfer(base+off)
    if not (ins(base+(0x134 if from_object else 0x163)).mnemonic == 'call'):
        raise AssertionError()
    if not (reg['rsi'] == 'exchange'):
        raise AssertionError()
    reg['rsp'] -= frame_size(0x54c2af0)
    for a in (0x54c2b01,0x54c2b09,0x54c2b11,0x54c2c77,0x54c2c7f):
        transfer(a)
    if not (ins(0x54c3773).op_str == 'qword ptr [rsp + 0x1f0], 1'):
        raise AssertionError()
    if not (ins(0x54c377c).op_str == '0x54c3c5c'):
        raise AssertionError()
    if not ([mem[reg['rsp']+d] for d in (0x14,0x1f8,0x1f0,0x120)] == [
        'date','rolling total','tag','supply']):
        raise AssertionError()


def main():
    if not (__debug__):
        raise AssertionError()
    image = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    for a,b in [(0x54c7b10,0x54c870b),(0x5b33d50,0x5b340f1),(BRIDGE,0x5b35f76),(0x54c2af0,0x54c4508)]:
        frame = fs.range_of(a)
        if not (frame['start'] == a and frame['end'] == b):
            raise AssertionError()
    _, code, rels, _ = extract('a','single')[BRIDGE]
    if not (any(r['offset'] == 0x136 and r['symbol']=='tier_changes' and r['kind']==9 for r in rels)):
        raise AssertionError()
    def read(a, n):
        return code[a:a+n] if a < len(code) else img.read(a,n)
    for base, obj in [(BRIDGE, False), (0, True)]:
        trace(read,base,obj)
        print('object' if obj else 'target', 'ecx=date r8=rolling total r9=tag [rsp]=supply')
    for a in [0x54c7e21,0x5b35b20,0x5b35b2e,0x10f,0x11f]:
        def changed(pos,n):
            data = bytearray(read(pos,n))
            if pos == a:
                data[3] ^= 8
            return bytes(data)
        try:
            trace(changed,0 if a < len(code) else BRIDGE,a < len(code))
        except (AssertionError,KeyError):
            print('rejected displacement change',hex(a))
        else:
            raise AssertionError(hex(a))


if __name__ == '__main__':
    main()
