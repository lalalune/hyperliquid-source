"""RE-002 #3929. Static replay of three crossbeam-deque placements."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIFO, LIFO, DROP = 0x14e5d60, 0x14e5e70, 0x14f0010
PEERS = {FIFO: 0x5bbfa10, LIFO: 0x5bbfb20, DROP: 0x5bc0490}
PATH = b'/home/ubuntu/hl/code_Mainnet/z_vendor/crossbeam-deque/src/deque.rs'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, context):
    if not ok:
        raise ValueError(context)


def packet(name):
    return HERE.parent / ('RE-002-node115-' + name)


def records(name, filename):
    doc = json.loads((packet(name) / filename).read_text())
    return {r['start']: r for r in doc['records']}


def check_object(obj, build, raw):
    i = build['section_index']
    sec = obj.get_section(i)
    require(sec.name.startswith('.text.' + build['symbol']) and sec.data() == raw, sec.name)
    rela = obj.get_section(i + 1)
    require(rela['sh_info'] == i, 'relocation owner')
    syms = obj.get_section(rela['sh_link'])
    for r, (off, kind, name, _, add) in zip(rela.iter_relocations(), build['fields'], strict=True):
        sym = syms.get_symbol(r['r_info_sym'])
        require((r['r_offset'], r['r_info_type'], r['r_addend']) == (off, kind, add), off)
        if name == 'anon.1':
            require(sym['st_shndx'] == 38, name)
            loc = obj.get_section(38).data()
            path = obj.get_section(37).data().split(bytes(1), 1)[0]
            ref, = obj.get_section(39).iter_relocations()
            require(syms.get_symbol(ref['r_info_sym'])['st_shndx'] == 37 and
                    ref['r_addend'] == ref['r_offset'] == 0 and
                    path.endswith(b'/crossbeam-deque-0.8.5/src/deque.rs') and
                    loc == struct.pack('<QQII', 0, len(path), 64, 33), 'source location')
        elif 'ArcInner' in name:
            require(sym['st_shndx'] == 27 and sym.name.startswith(name), name)
        else:
            require(sym.name == name, name)


def link(raw, start, fields, drop, loc, shift=None):
    out = bytearray(raw)
    for off, kind, name, addr, add in fields:
        if 'ArcInner' in name:
            addr = drop
        if name == 'anon.1':
            addr = loc
        require(kind in (2, 4, 9) and add == -4 and raw[off:off+4] == bytes(4), off)
        struct.pack_into('<i', out, off, addr + add - start - off + 8 * (off == shift))
    return bytes(out)


def check_cfg(start, data):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {i.address: i for i in md.disasm(data, start)}
    require(sum(i.size for i in code.values()) == len(data), 'decode')
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            require(i.operands[0].imm in code, i.address)
    return code


def caller(data):
    code = check_cfg(0x156ba40, data)
    def edge(pc, op, dest):
        ins = code[pc]
        require(ins.mnemonic == op and ins.operands[0].imm == dest, hex(pc))

    require(code[0x156bae5].op_str == 'byte ptr [rcx], 0', 'mode')
    edge(0x156bae8, 'je', 0x156bb69)
    for begin, head, target, back in [(0x156baee, 0x156bb10, FIFO, 0x156bb65),
                                      (0x156bb69, 0x156bb90, LIFO, 0x156bbe4)]:
        require(all(not i.group(cs.CS_GRP_JUMP) for a, i in code.items()
                    if begin <= a < head + 5), 'fallthrough')
        edge(head + 5, 'call', target)
        edge(back, 'jne', head)
        for delta, op, args in [(0, 'lea', 'rdi, [rsp + 0x40]'),
                                (10, 'mov', 'rax, qword ptr [rsp + 0x40]'),
                                (15, 'lock inc', 'qword ptr [rax]'),
                                (25, 'movzx', 'ecx, byte ptr [rsp + 0x58]')]:
            ins = code[head + delta]
            require((ins.mnemonic, ins.op_str) == (op, args), hex(ins.address))
        print(f'loop {head:#x} call {head+5:#x} -> {target:#x} backedge {back:#x}')


def main(obj):
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as f:
        b = f.read()
        require(digest(b) == SHA, 'node digest')
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        delta = text['sh_addr'] - text['sh_offset']
        relro = elf.get_section_by_name('.data.rel.ro')
        dyn = elf.get_section_by_name('.rela.dyn').data()
        slots = {a: (t, v) for a, t, v in struct.iter_unpack('<QQq', dyn)}
        path = b.index(PATH + b'\0')
        require(path == 0x4355b7, 'path')
        locs = sorted(a for a, pair in slots.items() if pair == (8, path)
                      and struct.unpack_from('<QII', b, a - relro['sh_addr'] +
                                            relro['sh_offset'] + 8) == (len(PATH), 64, 33))
        require(len(locs) == 6, locs)
        print('RE-002 #3929 node115', SHA)
        print('deque.rs 64:33', *map(hex, locs))
        for a, v in [(0x64df480, 0x6355830), (0x64df590, 0x63577f0),
                     (0x64df490, 0x141e251), (0x64df498, 0x141e264),
                     (0x64df4c0, 0x1680cab), (0x64df4a0, 0x635de30), (0x64df848, 0x1681e40)]:
            require(slots[a] == (8, v), hex(a))
        require(slots[0x64df508] == ((7 << 32) | 6, 0) and
                elf.get_section_by_name('.dynsym').get_symbol(7).name == 'memcpy', 'memcpy')
        plt = elf.get_section_by_name('.plt')
        pos = 0x63f0a50 - plt['sh_addr'] + plt['sh_offset']
        slot = 0x63f0a56 + struct.unpack_from('<i', b, pos+2)[0]
        resume, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                   if r['r_offset'] == slot]
        require(b[pos:pos+2] == b'\xff\x25' and resume['r_info_type'] == 7 and
                elf.get_section_by_name('.dynsym').get_symbol(resume['r_info_sym']).name
                == '_Unwind_Resume', 'resume PLT')
    fdes = {}
    with (ROOT / 'work/index/node-115-fde.tsv').open() as index:
        next(index)
        for line in index:
            a, end, n, _, ptr, *_ = line.split()
            if int(n) in (89, 258, 323, 597):
                fdes[int(a, 16)] = (int(end, 16), int(ptr, 16))

    def body(a):
        end, ptr = fdes[a]
        cie_back, disp, size = struct.unpack_from('<IiI', b, ptr + 4)
        cie = ptr + 4 - cie_back
        require(cie in (0xca6ed8, 0x103d604, 0x13d7108) and b[cie + (16 if cie == 0xca6ed8 else 24)] == 27
                and ptr + 8 + disp == a and a + size == end, hex(ptr))
        return b[a-delta:end-delta]

    peers = records('rayon-link', 'linked-comparison.json')
    old = records('zforks-wave3-byte-matches', 'records.json')
    old.update({DROP: records('deps-wave-join', 'census.json')[DROP]})
    for a in (DROP, FIFO, LIFO):
        peer = PEERS[a]
        r = old[a]
        folder = packet('deps-wave-join' if a == DROP else 'zforks-wave3-byte-matches')
        off = r['source_offset']
        raw = (folder / 'bodies.bin').read_bytes()[off:off+r['end']-a]
        build = peers[peer]['builds'][0]
        fields = build['fields']
        require(digest(raw) == r['source_body_sha256'] == peers[peer]['unlinked_sha256'], 'source')
        require([(x['offset'], x['kind'], x['addend']) for x in r['relocations']] ==
                [(x, k, d) for x, k, _, _, d in fields], 'field list')
        if obj:
            check_object(obj, build, raw)
        require(link(raw, peer, fields, PEERS[DROP], 0x64bd9c0) == body(peer), 'peer')
        if a == DROP:
            hits = [(x, loc) for x, (end, _) in fdes.items() if end-x == len(raw)
                    for loc in locs if link(raw, x, fields, DROP, loc) == body(x)]
            print('cleanup trials', len(locs) * sum(e-x == len(raw) for x, (e, _) in fdes.items()))
            print('cleanup matches', [(hex(x), hex(y)) for x, y in hits])
            require(hits == [(DROP, locs[0]), (peer, 0x64bd9c0)], hits)
        predicted = link(raw, a, fields, DROP, locs[0])
        actual = body(a)
        require(predicted == actual and digest(actual) == r['target_body_sha256'], hex(a))
        code = check_cfg(a, actual)
        for pos, _, _, _, _ in fields:
            require(link(raw, a, fields, DROP, locs[0], pos) != actual, 'shift')
        if a != DROP:
            require(link(raw, a, fields, PEERS[DROP], locs[0]) != actual, 'wrong cleanup')
            require(code[a+165].op_str == f'byte ptr [rbx + 0x18], {int(a == LIFO)}', 'flavor')
        equal = sum(x == y for x, y in zip(raw, actual, strict=True))
        print(f'{a:#x} FDE={fdes[a][1]:#x} raw={equal}/{len(raw)} linked={len(actual)}',
              digest(predicted), 'rejected shifts', len(fields))
        print('fields', ' '.join(f'{p}:{k}:{(DROP if "ArcInner" in s else locs[0] if s=="anon.1" else v):x}'
                                 for p, k, s, v, _ in fields))
    caller(body(0x156ba40))
    bad = bytearray(body(0x156ba40))
    bad[0x156bb16 - 0x156ba40] ^= 1
    try:
        caller(bad)
    except ValueError as e:
        require(str(e) == '0x156bb15', e)
        print('corrupted FIFO call rejected at', e)
    else:
        raise ValueError('corrupt caller accepted')
    extra = check_cfg(0x153e850, body(0x153e850))[0x153e8d5]
    require(extra.mnemonic == 'call' and extra.operands[0].imm == FIFO, 'extra FIFO')
    print('additional call 0x153e8d5 ->', hex(FIFO))


if __name__ == '__main__':
    if len(sys.argv) == 2:
        with open(sys.argv[1], 'rb') as stream:
            main(ELFFile(stream))
    else:
        require(len(sys.argv) == 1, 'usage: verify.py [rayon_core CGU 2 object]')
        main(None)
