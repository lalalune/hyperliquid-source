"""Test direct symbol closure for both cap-map operations, without new windows."""
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

import census as c


def source(out):
    alt = c.HERE.parent/'RE-001-node115-alt-l1map-insert/src/l1_map.rs'
    shutil.copyfile(alt, out/'l1_map.rs')
    shutil.copytree(c.HERE/'l1', out/'l1')
    code = (c.HERE/'caps.rs').read_text()
    code = code.replace('../../../src/node115-base/src/l1_map.rs', 'l1_map.rs')
    code = code.replace('put(&mut ch.schema.caps, asset, n)', 'ch.schema.caps.insert(asset, n)')
    code = code.replace('erase(&mut ch.schema.caps, &asset)', 'ch.schema.caps.remove(&asset)')
    code = code[:code.index('#[inline(never)]\nfn put')] + code[code.index('#[inline(never)]\nfn step'):]
    (out/'caps.rs').write_text(code)
    return c.digest(code.encode()), c.digest(alt.read_bytes())


def compile_units(out, deps, units):
    flags = ['rustc', '+1.95.0', '--edition=2024', '--crate-name', 'caps',
             '-L', 'dependency='+str(deps)]
    for lib in ['support', 'tikv_jemallocator']:
        path, = deps.glob('lib'+lib+'-*.rlib')
        flags += ['--extern', lib+'='+str(path)]
    subprocess.run(flags+['-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin',
                          f'-Ccodegen-units={units}', '-Csave-temps', '--emit=obj', 'caps.rs'],
                   cwd=out, check=True)
    funcs = {}
    for f in out.glob('caps.caps*.rcgu.o'):
        obj = ELFFile(io.BytesIO(f.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                sec = obj.get_section(sym['st_shndx'])
                if sym['st_value'] == 0 and sym['st_size'] == sec.data_size:
                    funcs.setdefault(sym.name, []).append((obj, sec))
    return funcs


def unwind_record(obj, symbol, node, frame):
    table = obj.get_section_by_name('.eh_frame')
    links = list(c.relocations(obj, table))
    pc, = [off for off, kind, add, _, sec in links
           if kind == 2 and add == 0 and sec.name == '.text.'+symbol]
    lsda = obj.get_section_by_name('.gcc_except_table.'+symbol)
    c.require(any(off == pc+9 and kind == 2 and add == 0 and sec.name == lsda.name
                  for off, kind, add, _, sec in links), 'LSDA edge')
    length = struct.unpack_from('<I',table.data(),pc-8)[0]+4
    src = table.data()[pc-8:pc-8+length]
    tgt = c.read(node,frame['fde'],84,'.eh_frame')
    c.require(src[12:17] == tgt[12:17] and src[16] == 4, 'range')
    c.require(length in (84,88) and tgt[:4] == struct.pack('<I',80)
              and src[21:] == tgt[21:]+bytes(length-84), 'CFI program and padding')
    c.require(not obj.get_section_by_name('.rela'+lsda.name) and
              lsda.data() == c.read(node,frame['lsda'],lsda.data_size,'.gcc_except_table'), 'LSDA')
    if length == 84:
        return c.sweeps.unwind(obj,symbol,node,frame)
    print('FDE padding', hex(frame['start']),length,src.hex(),tgt.hex())
    return dict(object_fde=src.hex(), target_fde=tgt.hex(), lsda_section=lsda.data().hex())


def compare(node, frames, va, symbol, funcs):
    (obj, sec), = funcs[symbol]
    frame = frames[va]
    body = sec.data()
    c.require(len(body) == frame['end']-va, (symbol, len(body)))
    target = c.read(node, va, len(body), '.text')
    refs = {r[0]:r for r in c.relocations(obj,sec)}
    rows = []
    for off, kind, add, name, ref in refs.values():
        c.require(kind in (2,4,9) and add == -4 and body[off:off+4] == bytes(4), off)
        addr = c.destination(target,va,off)
        rows.append(dict(offset=off,width=4,type=kind,addend=add,
                         symbol=name.split('.llvm.')[0],destination=hex(addr)))
    result = c.bp.compare(body,target,rows)
    c.require(result['relocation_qualified'], (symbol,result))
    c.require(not c.bp.compare(body,target,rows[1:])['relocation_qualified'], 'missing RELA')
    unwind = unwind_record(obj,symbol,node,frame)
    print(hex(va), symbol, len(body), result['raw_equal_bytes'], result['non_relocation_bytes'],
          'LSDA', len(unwind['lsda_section'])//2)
    return dict(va=hex(va), frame=frame, symbol=symbol, source=c.digest(body),
                target=c.digest(target), unwind=unwind, comparison=result, fields=rows), refs


def group(node, frames, deps, i, units):
    with tempfile.TemporaryDirectory(dir=c.ROOT/'work') as tmp:
        out = Path(tmp)
        hashes = source(out)
        funcs = compile_units(out, deps, units)
        name, = [k for k in funcs if k.startswith('_ZN4caps5apply17h')]
        va = c.STARTS[i]
        caller, refs = compare(node,frames,va,name,funcs)
        c.require(caller['source'] == c.digest((c.HERE/'bodies.bin').read_bytes()), 'caller body')
        c.require(list(refs) == list(c.PINS), 'caller RELAs')
        c.check_data(funcs[name][0][0], node, refs)
        group = [caller]
        for row in caller['fields']:
            off = row['offset']
            part, kind, lo, hi = c.PINS[off]
            direct = {0x106:'6remove17h',0x202:'6insert17h'}
            addr = (lo,hi)[i]
            c.require(row['destination'] == hex(addr) and row['type'] == kind
                      and direct.get(off,part) in row['symbol'], 'destination')
            if off in direct:
                link = refs[off][3]
                c.require(link.startswith('_ZN4caps3map18L1Map') and refs[off][4] is None, link)
                member, _ = compare(node,frames,addr,link,funcs)
                group.append(member)
                raw = bytearray(c.read(node,va,834,'.text'))
                other = (hi,lo)[i]
                struct.pack_into('<i',raw,off,other-va-off-4)
                c.require(c.bp.compare(funcs[name][0][1].data(),raw,caller['fields'])['relocation_qualified']
                          and c.destination(raw,va,off) != addr, 'swapped copy')
        c.require(len(group) == 3, 'two operation links')
        # Lower and upper copies share different sets of concrete subroutines.
        remove, insert = [{r['offset']:r for r in m['fields']} for m in group[1:]]
        for lower, upper, ins, role in [(155,177,391,'binary_search_by'),
                                         (509,327,201,'from_iter'),(647,455,327,'dying_next')]:
            a, b = remove[(lower,upper)[i]], insert[ins]
            if role == 'binary_search_by':
                c.require(a['symbol'] != b['symbol'], 'distinct instantiations')
                search = int(a['destination'],16)
                c.require(frames[search]['end'] == search+289, 'search FDE')
                for r in (a,b):
                    (unit,section), = funcs[r['symbol']]
                    c.require(not unit.get_section_by_name('.rela'+section.name)
                              and section.data() == c.read(node,search,289,'.text'), 'search body')
                print('two raw matches at',hex(search),c.digest(section.data()))
            else:
                c.require(a['symbol'] == b['symbol'], role)
            c.require(role in a['symbol'] and role in b['symbol']
                      and a['destination'] == b['destination']
                      and int(a['destination'],16) in frames, role)
        c.require(insert[327]['destination'] == insert[711]['destination']
                  and insert[327]['symbol'] == insert[711]['symbol'], 'second iterator call')
        print('shared operation edges OK')
        return dict(cgus=units, hashes=hashes, records=group)


def run(cache):
    data = c.BINARY_PATH.read_bytes()
    c.require(c.digest(data) == c.EXPECTED_BINARY_SHA256, 'digest')
    node = ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in c.eh_frame_records(data)[1]}
    print(c.EXPECTED_BINARY_SHA256, subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())
    groups = []
    for i, units in enumerate((16,6)):
        first, second = [group(node,frames,cache/'release/deps',i,units) for _ in range(2)]
        c.require(first == second, 'repeat')
        groups.append(first)
    return json.dumps(dict(node115=c.EXPECTED_BINARY_SHA256,groups=groups),indent=2)+'\n'


if __name__ == '__main__':
    result = run(Path(sys.argv[1]).resolve())
    file = Path(__file__).resolve().parent/'joint.json'
    if sys.argv[2:] == ['--write']:
        file.write_text(result)
    c.require(file.read_text() == result, 'joint comparison')
    print('PASS two builds per group, direct symbol references, missing fields and swapped copies')
