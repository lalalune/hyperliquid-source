"""Follow the actual split and serial paths from the 14-CGU Rayon bridge. MIT."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import struct

from worker import A, SHA, BRIDGE, HERE, LOCAL, RECUR, ELFFile, compare, describe, digest, frames, linked, read, rel32, text
from jobs import inspect, slots

SCHED, JOIN = 0x3b91fe0, 0x3b8ab50


def build(folder):
    with ExitStack() as stack:
        def load(p):
            return ELFFile(stack.enter_context(p.open('rb')))
        binary = load(folder/'probe')
        funcs = []
        for p in sorted(folder.glob('probe.probe.*.rcgu.o')):
            o = load(p)
            funcs.extend((o,s) for s in o.get_section_by_name('.symtab').iter_symbols()
                         if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])

        def path(parent, off, tag):
            ref, = [f for f in text(*parent)[2] if f['offset'] == off]
            assert ref['kind'] == 4 and ref['addend'] == -4 and tag in ref['symbol']
            dest, = [f for f in funcs if f[1].name == ref['symbol'].removeprefix('.text.')]
            pc, body = linked(binary,parent[1].name)
            assert rel32(pc,body,off) == linked(binary,dest[1].name)[0]
            return dest

        pair, = [f for f in funcs if 'bridge_producer_consumer6helper' in f[1].name
                 and f[1]['st_size'] == 575]
        _, body, fields = text(*pair)
        target = read(BRIDGE, frames[BRIDGE]['end']-BRIDGE, '.text')
        if folder.name == 'cgu13':
            stats = compare(body,target,fields)
            assert len(stats['non_relocation_difference_offsets']) == 107
            return dict(stats, symbol=pair[1].name, relocations=fields,
                        source_body_sha256=digest(body), source_hex=body.hex()), None

        body, row = inspect(*pair, BRIDGE)
        assert row['relocation_qualified'] and frames[BRIDGE]['lsda'] is None
        pc, code = linked(binary,pair[1].name)
        assert compare(body,code,fields)['relocation_qualified']
        row['linked'] = pc
        refs = row['relocations']
        assert [int(x['destination'],16) for x in refs] == [
            A, 0x5bbd780, 0x64e4e70, SCHED, 0x7a160f, 0x646f068, 0x64df6b8,
            0x7d3c9f, 0x648f4f8, 0x64df6b8]
        assert [x['relative'] for x in refs if x['kind']==9] == ['0x5bbc210','0x1680e80','0x1680e80']
        worker = path(pair,156,'consume_iter')
        local = path(worker,220,'SnapshotRoot')
        recur = path(local,142,'SnapshotRoot')
        assert local != recur and path(local,269,'SnapshotRoot') == recur
        assert path(recur,142,'SnapshotRoot') == path(recur,269,'SnapshotRoot') == recur
        scheduler = path(pair,495,'9in_worker')
        join = path(scheduler,81,'join_context')
        assert path(join,496,'6helper') == pair
        assert path(path(join,731,'run_inline'),100,'6helper') == pair
        assert rel32(SCHED,read(SCHED,164),81) == JOIN
        for f, a in [(worker,A),(local,LOCAL),(recur,RECUR),(join,JOIN)]:
            other, b = describe(f,a)
            assert other['relocation_qualified']
            if a == A:
                assert b == (HERE/'worker.bin').read_bytes()
            row.setdefault('witnesses',[]).append(other)
        # Decode the two split bounds locations using each ELF's own RELATIVE addends.
        rel = {r['r_offset']: r['r_addend'] for r in binary.get_section_by_name('.rela.dyn')
               .iter_relocations() if r['r_info_type']==8}
        def fetch(addr,n):
            sec, = [s for s in binary.iter_sections() if s.name in ('.rodata','.data.rel.ro')
                    and 0 <= addr-s['sh_addr'] <= s.data_size-n]
            i = addr-sec['sh_addr']
            return sec.data()[i:i+n]
        for i, suffix in [(4,'src/slice/mod.rs'),(7,'src/vec.rs')]:
            msg, loc = refs[i:i+2]
            x = rel32(pc,code,msg['offset'])
            y = rel32(pc,code,loc['offset'])
            assert fetch(x,9) == read(int(msg['destination'],16),9) == b'mid > len'
            d = int(loc['destination'],16)
            n, l, c = struct.unpack('<QII',read(d+8,16))
            m, line, column = struct.unpack('<QII',fetch(y+8,16))
            assert read(slots[d],n).endswith(('rayon/'+suffix).encode())
            assert fetch(rel[y],m).endswith(('rayon-1.10.0/'+suffix).encode())
            assert (line,column) == (l,c)
            loc.update(suffix=suffix,line=line,column=column)
        return row, body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs',nargs=2,type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    doc = {}
    for mode in ('cgu13','cgu14'):
        a, b = [build(d/mode) for d in args.dirs]
        assert a == b
        row, data = a
        doc[mode] = row
        print(mode,hex(BRIDGE),row['bytes'],row['raw_equal_bytes'],
              row['equal_non_relocation_bytes'],len(row['non_relocation_difference_offsets']))
    doc.update(target_sha256=SHA)
    for name, blob in [('bridge.bin',data),('bridge.json',(json.dumps(doc,indent=1)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        else:
            assert (HERE/name).read_bytes() == blob


if __name__ == '__main__':
    main()
