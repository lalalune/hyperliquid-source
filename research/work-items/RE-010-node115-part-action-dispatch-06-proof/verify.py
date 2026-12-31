"""Offline GovVote symbol placement. Never run the linked code."""
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
HARNESS = ITEMS / 'RE-010-node115-action-dispatch-logic-byte-matches/harness'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PEERS = dict(delegate=0x2c060b0, reserve=0x2c0b5a0, nop=0x2c11290, spot=0x2c12c10)
START = 0x2c19100
sha = lambda b: hashlib.sha256(b).hexdigest()


def check(ok, label):
    if not ok:
        raise ValueError(label)


def build(tmp, deps):
    handlers = ITEMS / 'RE-010-node115-governance-handlers'
    wrapper = ITEMS / 'RE-010-node115-governance-vote-wrapper'
    for src in [ITEMS / 'RE-010-node115-account-wrappers/main.rs',
                HARNESS / 'ad_res_unit/src/other.rs', handlers / 'boundary.rs']:
        shutil.copyfile(src, tmp / src.name)
    for patch in [handlers / 'handlers.patch', wrapper / 'vote.patch']:
        subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp,
                       input=patch.read_bytes(), check=True)
    check(sha((tmp/'main.rs').read_bytes()) ==
          'ea7e5819db90e898c7e8c88567eb8a08390c8724221586b5f909ec010eb556fd', 'probe')
    rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
    subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=tmp, check=True)
    cmd = rust + ['-Cllvm-args=--machine-sink-split-probability-threshold=100',
                  '-Cllvm-args=--tail-dup-size=1', '-Ccodegen-units=16', '-Clto=thin',
                  '--emit=obj', '-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
    for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
        lib, = deps.glob('lib' + name + '-*.rlib')
        cmd += ['--extern', f'{name}={lib}']
    subprocess.run(cmd + ['main.rs'], cwd=tmp, check=True)
    obj, = [ELFFile(io.BytesIO(p.read_bytes())) for p in tmp.glob('main.main.*rcgu.o')
            if b'e2b_gov17h' in p.read_bytes() and b'.rela.text._ZN4main7e2b_gov17h' in p.read_bytes()]
    result = {}
    for name in [*PEERS, 'gov']:
        rel, = [s for s in obj.iter_sections() if s.name.startswith('.rela.text.')
                and 'e2b_' + name + '17h' in s.name]
        code = obj.get_section(rel['sh_info']).data()
        fields = []
        for r in rel.iter_relocations():
            sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
            symbol = sym.name or obj.get_section(sym['st_shndx']).name
            off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
            check(kind in (2, 4, 9) and add == -4 and code[off:off+4] == bytes(4), 'RELA')
            fields.append((off, (kind, add, symbol)))
        result[name] = code, fields
    symbol = dict(result['gov'][1])[1241][2]
    locations = []
    for path in tmp.glob('main.main.*rcgu.o'):
        with path.open('rb') as stream:
            section = ELFFile(stream).get_section_by_name('.data.rel.ro.' + symbol)
            if section is not None:
                locations.append(struct.unpack('<QQII', section.data()))
    (_, _, line, column), = locations
    check((line, column) == (697, 26), 'compiler location')
    print('shared IndexMap descriptor compiler line/column', line, column)
    return result


def fdes(elf):
    hdr = elf.get_section_by_name('.eh_frame_hdr')
    frame = elf.get_section_by_name('.eh_frame')
    h, f = hdr.data(), frame.data()
    check(h[:4] == bytes.fromhex('011b033b'), 'header encoding')
    index = {hdr['sh_addr'] + pc: hdr['sh_addr'] + ptr - frame['sh_addr']
             for pc, ptr in struct.iter_unpack('<ii', h[12:])}
    def extent(pc):
        ptr = index[pc]
        back, delta, size = struct.unpack_from('<IiI', f, ptr + 4)
        cie = ptr + 4 - back
        check(f[cie+8:cie+14] == b'\x01zPLR\0' and f[cie+24] == 0x1b, 'CIE pcrel sdata4')
        check(frame['sh_addr'] + ptr + 8 + delta == pc, 'FDE start')
        return size
    return extent


def matches(code, data, offsets):
    mask = {i for off in offsets for i in range(off, off+4)}
    return len(code) == len(data) and all(a == b or i in mask
                                         for i, (a, b) in enumerate(zip(code, data)))


def source(row):
    spec = row['source']
    pos = spec['offset']
    raw = (ROOT / spec['path']).read_bytes()[pos:pos+row['end']-row['start']]
    check(sha(raw) == spec['body_sha256'], 'registered source')
    return raw


def agree(values):
    check(len(values) == 4 and len(set(values)) == 1, 'peer disagreement')
    return values[0]


def verify(objects, emit):
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(raw) == PIN, 'node digest')
    print('node115', PIN)
    elf = ELFFile(io.BytesIO(raw))
    size = fdes(elf)
    text = elf.get_section_by_name('.text')
    start, data = text['sh_addr'], text.data()
    def body(pc):
        return data[pc-start:pc-start+size(pc)]
    def rows(component):
        return json.loads((ROOT / ('research/byte-windows/fp-'+component+'.json')).read_text())['windows']
    dispatch = rows('action-dispatch')
    code, fields = objects['gov']
    check(len(code) == size(START) == 1290 and len(fields) == 14, 'caller shape')
    check(sha(code) == '40b590f4c4b59cf987936594759ac72d8a6a4615e7fe1458818688b68bf0306e', 'rebuilt body')
    excerpts = {}
    for name, (body_bytes, rels) in objects.items():
        excerpts[name] = dict(hex=body_bytes.hex(), rela=[
            [off, kind, add, re.sub(r'\.llvm\.\d+$', '.llvm.*', sym)]
            for off, (kind, add, sym) in rels])
    archive = HERE/'objects.json'
    if emit:
        archive.write_text(json.dumps(excerpts, indent=2, sort_keys=True)+'\n')
    check(json.loads(archive.read_text()) == excerpts, 'compiler excerpts')
    bindings = {}
    for name, addr in PEERS.items():
        peer, rel = objects[name]
        candidates = [r['start'] for r in dispatch if r['end']-r['start'] == len(peer)
                      and not (r['start'] < START+len(code) and START < r['end'])
                      and matches(peer, body(r['start']), dict(rel))]
        check(candidates == [addr], 'peer uniqueness '+name)
        actual = body(addr)
        print(name, hex(addr), 'FDE', len(peer), 'fields', len(rel), 'unique among disjoint rows')
        for off, key in rel:
            dest = addr + off + struct.unpack_from('<i', actual, off)[0] - key[1]
            witnesses = bindings.setdefault(key, {})
            check(witnesses.setdefault(name, dest) == dest, 'repeated reference')
    core, = [r for r in rows('staking') if r['id'] == 'node115-staking-vote-3c33f10']
    vote = core['start']
    archived = source(core)
    record, = json.loads((ROOT/core['evidence']).read_text())['records']
    offsets = [r['offset'] for r in record['relocations']]
    check(len(offsets) == 22 and min(offsets) == 102 and size(vote) == len(archived) == 2462
          and data.count(archived[:102]) == 1 and matches(archived, body(vote), offsets)
          and sha(body(vote)) == core['target_body_sha256'], 'vote callee')
    got = elf.get_section_by_name('.got')
    relative = {a: v for a, typ, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                if typ == 8}
    def resolve(table):
        slot, = [a for a, v in table.items() if v == vote
                 and got['sh_addr'] <= a < got['sh_addr']+got['sh_size']]
        return slot
    slot = resolve(relative)
    print('vote FDE', hex(vote), '2374/2374 unmasked unique prefix, sole GOT RELATIVE', hex(slot))
    parts, cursor, new = [], 0, {}
    for off, key in fields:
        kind, add, sym = key
        if sym.startswith('_ZN8boundary4vote17h'):
            check(kind == 9 and key not in bindings, 'vote import')
            dest = slot
            new[off] = dest
        else:
            dest = agree(list(bindings[key].values()))
            if kind == 2:
                check(sym.startswith('anon.') and dest in relative, 'location')
                loc = elf.get_section_by_name('.data.rel.ro')
                length, line, col = struct.unpack_from('<QII', loc.data(), dest-loc['sh_addr']+8)
                ro = elf.get_section_by_name('.rodata')
                pos = relative[dest]-ro['sh_addr']
                check(ro.data()[pos:pos+length].endswith(b'/indexmap/src/map.rs')
                      and (line, col) == (762, 26), 'target descriptor')
                print('shared IndexMap descriptor target line/column', line, col)
                new[off] = dest
        # Emit each ELF expression between immutable compiler fragments.
        parts.extend([code[cursor:off], struct.pack('<i', dest + add - (START + off))])
        cursor = off + 4
        print(off, {2:'PC32',4:'PLT32',9:'GOTPCREL'}[kind], add, hex(dest),
              re.sub(r'\.llvm\.\d+$', '.llvm.*', sym))
    linked = b''.join(parts + [code[cursor:]])
    check(list(new) == [1118, 1241], 'new placements')
    caller, = [r for r in dispatch if r['start'] == START]
    while 'relocations-wave1/' not in caller['source']['path']:
        caller = caller['prior_candidate']
    prior = source(caller)
    target = body(START)
    diff = [i for i, (a,b) in enumerate(zip(prior,target)) if a != b]
    check(diff == [i for off in new for i in range(off,off+4)], 'prior differences')
    check(linked == target, 'unmasked comparison')
    print('GovVote FDE raw 1282 -> 1290/1290', sha(linked))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(target, START))
    check(sum(i.size for i in ins) == len(target), 'complete decode')
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith('j'):
            check(int(i.op_str, 0) in boundaries, 'branch destination')
        if i.address in (0x2c1955c,0x2c19562,0x2c19569,0x2c1956b,0x2c1956d,0x2c1956f,0x2c195c0,0x2c195c2,0x2c195d6,0x2c195e6):
            print(hex(i.address), i.mnemonic, i.op_str)
    # Corrupt the actual relocation table and one decoded peer witness separately.
    changed = relative.copy()
    changed[slot] ^= 1
    try:
        resolve(changed)
    except ValueError:
        pass
    else:
        raise ValueError('accepted corrupt GOT addend')
    key = dict(fields)[1241]
    witnesses = bindings[key].copy()
    witnesses['reserve'] ^= 8
    try:
        agree(list(witnesses.values()))
    except ValueError:
        pass
    else:
        raise ValueError('accepted inconsistent peer location')
    for n in range(len(target)):
        damaged = bytearray(target)
        damaged[n] ^= 1
        check(linked != damaged, 'corrupt input')
    print('rejected 1290 single-bit corruptions plus corrupt GOT addend and reserve location')
    for name, blob in [('rebuilt', code), ('linked', linked)]:
        path = HERE / (name+'.hex')
        if emit:
            path.write_text(blob.hex()+'\n')
        check(bytes.fromhex(path.read_text()) == blob, name)


if __name__ == '__main__':
    with TemporaryDirectory(dir=ROOT/'work') as folder:
        verify(build(Path(folder), Path(sys.argv[1]).resolve()/'release/deps'), '--emit' in sys.argv)
