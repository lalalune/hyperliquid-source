"""Static comparison of the deposit map and the functions selected by its RELAs."""
import io
import json
from pathlib import Path
import subprocess
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-010-i3917-bridge-voter-vectors')
from collect import Image, checked, destination, digest, require, resume, size, v

ROOT, DEDUP, SMALL, SHRINK, GUARD = 0x3bcc440, 0x3d99730, 0x436e0a0, 0x4563a70, 0x4521cc0
GOT = {0x64e92d8: 0x36f5260, 0x64df4a0: 0x635de30, 0x64df588: 0x635a7a0,
       0x64df498: 0x141e264}
EXTERNAL = {0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64dfb50: 'memcmp'}
RESUME = 0x63f0a50
GRAPH = {
    ROOT: (354, [(0x3dda220, 'SpecFromIter'), (DEDUP, 'dedup_by'), (0x3883480, 'BTreeMap'),
                 (SHRINK, '9shrink_to'), (SMALL, 'insertion_sort_shift_left'),
                 (0x64e92d8, 'driftsort_main'), (0x64df4a0, '_rjem_sdallocx'),
                 (RESUME, '_Unwind_Resume')]),
    DEDUP: (312, []),
    SMALL: (257, [(0x64dfb50, 'memcmp')]),
    SHRINK: (334, [(0x64df508, 'memcpy'), (0x64df508, 'memcpy'), (0x64df568, 'memmove'),
                   (0x64df588, '_rjem_realloc'), (0x64df498, 'handle_error'),
                   (0x64df4a0, '_rjem_sdallocx'), (GUARD, 'shrink_to..Guard'),
                   (RESUME, '_Unwind_Resume')]),
    GUARD: (137, [(0x64df568, 'memmove'), (0x64df508, 'memcpy')]),
}


def unwind(section, node, va, fields):
    elf, idx = section
    syms = elf.get_section_by_name('.symtab')
    eh = elf.get_section_by_name('.eh_frame').data()
    refs = {}
    for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        refs[r['r_offset']] = (s['st_shndx'], s.name, r['r_info_type'], r['r_addend'])
    start, = [o for o, (k, _, kind, add) in refs.items() if (k, kind, add) == (idx, 2, 0)]
    f = start-8
    read = lambda p: int.from_bytes(eh[p:p+4], 'little')
    c = f+4-read(f+4)
    require(0 <= c < f and read(c+4) == 0, 'object CIE')
    frame = eh[f:f+4+read(f)]
    common = eh[c:c+4+read(c)]
    target = node.extract(va, size(node, va), [dict(offset=r['offset'], target_va=int(r['destination'],16))
                                              for r in fields])
    for key in ('common','frame'):
        expected = checked(target,key,bytes.fromhex(target[key]))
        if key == 'common':
            require(expected == common,'CIE comparison')
        else:
            require(frame[8:12] == bytes(4) and frame[12:] ==
                    expected[12:] + bytes(4 if va == ROOT else 0), 'FDE program')
    raw = dict(frame=frame.hex(), common=common.hex())
    if target['lsda']:
        require(refs[c+19][1:] == ('DW.ref.rust_eh_personality',2,0),'personality')
        index, _, kind, add = refs[f+17]
        table = elf.get_section(index)
        require((kind,add) == (2,0) and table.name.startswith('.gcc_except_table.'),'LSDA section')
        body = bytes.fromhex(target['table'])
        require(table.data() == body,'LSDA')
        raw['table'] = table.data().hex()
    return dict(node=target, object=raw)


def objects(lib):
    result = {}
    members = subprocess.check_output(['ar', 't', lib], text=True).splitlines()
    require(len(members) == len(set(members)), 'ambiguous archive')
    for member in members:
        if not member.endswith('.o'):
            continue
        elf = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
        syms = elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            sec = elf.get_section(sym['st_shndx'])
            require(sec['sh_flags'] & 4 and sym['st_value'] == 0 and
                    sym['st_size'] == sec.data_size, 'function extent')
            rel = elf.get_section_by_name('.rela'+sec.name)
            fields = [] if not rel else sorted(
                (r['r_offset'], r['r_info_type'], r['r_addend'],
                 syms.get_symbol(r['r_info_sym']).name) for r in rel.iter_relocations())
            require(sym.name not in result, 'duplicate symbol')
            result[sym.name] = (sec.data(), fields, (elf, sym["st_shndx"]))
    return result


def root(table):
    name, = [n for n in table if 'deposit..Amounts' in n and 'FromIterator' in n]
    return name


def compare(target, body, offsets):
    require(len(body) == len(target), 'extent')
    out = bytearray(target)
    for off in offsets:
        require(body[off:off+4] == bytes(4), 'RELA field')
        out[off:off+4] = bytes(4)
    require(out == body, 'unmasked difference')


def run(node, elf, path):
    table = objects(path/'libdeposit.rlib')
    names = {ROOT: root(table)}
    external = elf.get_section_by_name('.dynsym')
    slots = {r['r_offset']: external.get_symbol(r['r_info_sym']).name
             for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 6 and r['r_addend'] == 0}
    rows = []
    require(node.read(0x44ade1e, 1) == b'\xe8' and
            destination(node.read(0x44ade1e, 5), 0x44ade1e, 1) == ROOT, 'caller')
    for va, (n, expected) in GRAPH.items():
        sym = names[va]
        body, relas, section = table[sym]
        require(n == size(node, va), 'FDE extent')
        target = node.read(va, n)
        offsets = []
        fields = []
        for (off, kind, add, name), (dst, role) in zip(relas, expected, strict=True):
            indirect = dst in GOT or dst in EXTERNAL
            require(kind == (9 if indirect else 4) and add == -4 and role in name, 'symbol')
            require(destination(target, va, off) == dst, 'destination')
            require(0 < off <= n-4 and (not offsets or off >= offsets[-1]+4), 'offset')
            offsets.append(off)
            item = dict(offset=off, type=kind, addend=add, symbol=name, destination=hex(dst))
            if dst in EXTERNAL:
                require(name == slots[dst] == EXTERNAL[dst], 'external GOT')
            elif dst == RESUME:
                require(name == role, 'unwind')
                item['slot'] = resume(elf, node.read, dst)
            else:
                addr = GOT.get(dst, dst)
                if dst in GOT:
                    require(node.dynamic[dst] == hex(addr), 'dynamic addend')
                require(names.setdefault(addr, name) == name, 'inconsistent symbol')
                item.update(function=hex(addr), extent=size(node, addr))
                if name in table:
                    item['object_extent'] = len(table[name][0])
            fields.append(item)
        compare(target, body, offsets)
        for i in range(n):
            changed = bytearray(body)
            changed[i] ^= 1
            try:
                compare(target, changed, offsets)
            except ValueError:
                continue
            raise ValueError('accepted byte mutation')
        rows.append(dict(start=hex(va), end=hex(va+n), symbol=sym,
                         unwind=unwind(section,node,va,fields), object_bytes=body.hex(), target_bytes=target.hex(), fields=fields,
                         equal=sum(a == b for a,b in zip(target,body)), outside=n-4*len(fields)))
    control = objects(path/'libfirst.rlib')
    kept = root(control)
    require(all("dedup_by" not in name for _,_,_,name in control[kept][1]), "unexpected dedup call")
    sizes = [len(control[kept][0])]
    require(sizes == [559], 'keep-first negative control')
    return dict(target_sha256=v.SHA, rows=rows, keep_first=sizes)


if __name__ == '__main__':
    data = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target digest')
    image = Image(data, True)
    elf = ELFFile(io.BytesIO(data))
    a, b = [run(image, elf, Path(d)) for d in sys.argv[1:]]
    require(a == b, 'two-build drift')
    print(json.dumps(a, indent=2, sort_keys=True))
