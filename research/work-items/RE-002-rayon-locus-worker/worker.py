"""RE-002 #11387. Compare the Locus Rayon worker and the drops it actually calls. MIT."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-rayon-stack-strides')
from jobs import CS, SHA, compare, describe, digest, frames, linked, read, rel32, text

HERE = Path(__file__).resolve().parent
A, BRIDGE, LOCAL, RECUR, WRITER = 0x457ccb0, 0x3ebe3f0, 0x41c70d0, 0x3d95590, 0x41d4490


def build(folder):
    with ExitStack() as stack:
        def load(p):
            return ELFFile(stack.enter_context(p.open('rb')))
        binary = load(folder/'bin')
        funcs = []
        for p in sorted(folder.glob('*.o')):
            obj = load(p)
            funcs.extend((obj, s) for s in obj.get_section_by_name('.symtab').iter_symbols()
                         if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])

        def callee(pair, off, expected):
            edge, = [r for r in text(*pair)[2] if r['offset'] == off]
            assert expected in edge['symbol'] and (edge['kind'], edge['addend']) == (4, -4)
            pc, code = linked(binary, pair[1].name)
            child, = [f for f in funcs if f[1].name == edge['symbol'].removeprefix('.text.')]
            assert rel32(pc, code, off) == linked(binary, child[1].name)[0]
            return child

        def measure(pair, a):
            row, body = describe(pair, a)
            pc, code = linked(binary, pair[1].name)
            assert compare(body, code, row['relocations'])['relocation_qualified']
            return dict(row, linked=pc), body

        caller, = [f for f in funcs if 'bridge_producer_consumer6helper' in f[1].name
                   and f[1]['st_size'] == 597]
        bridge, _ = measure(caller, BRIDGE)
        assert bridge['extent_mismatch']
        leaf = callee(caller, 175, '6Folder12consume_iter')
        variant = folder.name
        if variant == 'plain':
            body = text(*leaf)[1]
            assert body == read(0x26e1660, frames[0x26e1660]['end']-0x26e1660, '.text')
            assert not text(*leaf)[2] and len(body) == 394
            return [dict(start=A, source_length=len(body), symbol=leaf[1].name,
                         source_body_sha256=digest(body), extent_mismatch=True), bridge], body

        worker, body = measure(leaf, A)
        assert [r['destination'] for r in worker['relocations']] == [hex(LOCAL), '0x63f0a50']
        assert worker['relocation_qualified'] and worker['raw_equal_bytes'] == 430
        # Calls through the input trait object stay outside both masks.
        ins = {i.address-A:i for i in CS.disasm(body,A)}
        assert [(i,ins[i].mnemonic,ins[i].op_str) for i in (174,212)] == [
            (174,'call','qword ptr [r14 + 0x18]'), (212,'call','qword ptr [r14 + 0x20]')]
        bad = bytearray(body)
        bad[177] = 32
        assert not compare(bad, read(A,438),worker['relocations'])['relocation_qualified']
        local = callee(leaf, 220, 'snapshot_root..SnapshotRoot')
        loc, _ = measure(local, LOCAL)
        if variant == 'retained':
            assert loc['extent_mismatch'] and loc['source_length'] == 252
            return [worker, bridge, loc], body

        rec = callee(local, 142, 'snapshot_root..SnapshotRoot')
        writer = callee(local, 61, 'BufWriter')
        assert local != rec
        for parent in (local, rec):
            assert callee(parent, 61, 'BufWriter') == writer
            for offset in (142,269):
                assert callee(parent, offset, 'snapshot_root..SnapshotRoot') == rec
        recursive, _ = measure(rec, RECUR)
        for r in (loc, recursive):
            assert r['relocation_qualified']
            assert [x.get('relative',x['destination']) for x in r['relocations']] == [
                hex(WRITER), '0x635de30', hex(RECUR), '0x635de30', '0x635de30',
                hex(RECUR), '0x635de30', '0x63f0a50', '0x1680cab']
        payload, _ = measure(writer, WRITER)
        assert payload['extent_mismatch'] and payload['source_length'] == 568
        return [worker, bridge, loc, recursive, payload], body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    raw = read(BRIDGE, frames[BRIDGE]['end']-BRIDGE, '.text')
    call, = [i for i in CS.disasm(raw,BRIDGE) if i.address == 0x3ebe48b]
    assert call.bytes[0] == 232 and rel32(BRIDGE,raw,156) == A
    doc = dict(target_sha256=SHA, site=call.address, call=call.bytes.hex())
    for variant in ('plain','retained','layout'):
        a, b = [build(d/variant) for d in args.dirs]
        assert a == b
        rows, data = a
        doc[variant] = rows
        for r in rows:
            print(variant, hex(r['start']), r['source_length'], frames[r['start']]['end']-r['start'],
                  r.get('raw_equal_bytes'), r.get('equal_non_relocation_bytes'), len(r.get('lsda',''))//2)
    assert doc['retained'][0]['source_body_sha256'] == digest(data)
    for name, blob in [('worker.bin',data), ('records.json',(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        else:
            assert (HERE/name).read_bytes() == blob


if __name__ == '__main__':
    main()
