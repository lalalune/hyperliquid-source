"""Check both linked H1 client read paths, including the negative cleanup configurations."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-002-hyper-body-pair'))
from pair import SHA, compare, compare_symbol, digest, frames, linked, read, text, unwind

TARGETS = ((0x172a140,0x172a5d0,0x172aad0), (0x2afe4c0,0x2afe950,0x2aff2e0))
ROLES = ('maybe_notify','force_io_read','poll_read_body')
CASES = (12,4,3,2)
PREVIOUS = (HERE.parent/'RE-002-i3929-harness-same-extent-census/bodies.bin').read_bytes()


def target_call(code, offset, base):
    assert code[offset] == 0xe8
    return base+offset+5+struct.unpack_from('<i',code,offset+1)[0]


def measure(binary, funcs, f, n, branch, role):
    a = TARGETS[branch][role]
    obj, s = f
    row = compare_symbol(f, a)
    sec, body, refs = text(obj, s)
    entry, linked_body = linked(binary, s.name)
    assert compare(body, linked_body, refs)['relocation_qualified']
    row.update(units=n, branch=branch, role=ROLES[role], linked_va=entry,
               linked_sha256=digest(linked_body), calls=[])
    if role < 2:
        calls = ([78,1135],[21,413])[role]
        dest = ((0x175bc10,0x17263b0),(0x2e29a10,0x2ab0780))[branch]
    else:
        calls = [r['offset'] for r in refs if '12maybe_notify17h' in r['symbol']]
        assert len(calls) == 1
        if row.get('relocation_qualified'):
            assert calls == [1627]
        dest = [TARGETS[branch][0]]
    for i, va in zip(calls,dest):
        r, = [e for e in row['relocations'] if e['offset'] == i]
        name = r['symbol'].removeprefix('.text.')
        assert body[i-1] == 0xe8 and r['kind'] == 4
        if row.get('relocation_qualified'):
            assert int(r['destination'],16) == va
        pair, = funcs[name]
        child = compare_symbol(pair, va)
        child['linked_va'], _ = linked(binary, name)
        assert child['linked_va'] == entry+i+4+struct.unpack_from('<i',linked_body,i)[0]
        row['calls'].append(child)
    if row.get('relocation_qualified'):
        if role == 2:
            row['local_callees'] = {}
            for ref in row['relocations']:
                if ref['kind'] != 4 or ref['offset'] == 1627:
                    continue
                address = int(ref['destination'], 16)
                name = ref['symbol'].removeprefix('.text.')
                if address in frames and len(funcs.get(name, ())) == 1:
                    local = compare_symbol(funcs[name][0], address)
                    row['local_callees'][hex(address)] = local
            if branch:
                # The +205 recursive call uses a local displacement without an object relocation.
                assert target_call(body, 205, a) == target_call(read(a,len(body),'.text'),205,a) == a
        cfi, lsda = unwind(obj, sec, len(body))
        ptr = frames[a]['fde']
        raw = read(ptr,int.from_bytes(read(ptr,4),'little')+4,'.eh_frame')
        assert raw[16] == 4 and raw[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
        assert lsda and lsda == read(frames[a]['lsda'],len(lsda))
        row.update(cfi=cfi.hex(),lsda=lsda.hex())
    return row, body


def collect(rep, n):
    root = Path(f'work/i27twinread/{rep}-{n}')
    with ExitStack() as stack:
        binary = ELFFile(stack.enter_context((root/'probe').open('rb')))
        funcs, methods = {}, {}
        for p in sorted(root.glob('*.rcgu.o')):
            stream = stack.enter_context(p.open('rb'))
            if stream.read(4) != b'\x7fELF':
                continue
            stream.seek(0)
            obj = ELFFile(stream)
            branch = int(p.name.split('.')[1] == 'hl_dualtls')
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or s['st_info']['type'] != 'STT_FUNC':
                    continue
                funcs.setdefault(s.name, []).append((obj,s))
                if not s.name.startswith('_ZN5hyper5proto2h14conn21Conn'):
                    continue
                for i, role in enumerate(ROLES):
                    if role+'17h' in s.name:
                        assert (branch,i) not in methods
                        methods[branch,i] = obj,s
        assert len(methods) == 6
        return [measure(binary, funcs, methods[b,i], n, b, i) for b in (1,0) for i in range(3)]


def check(row, body):
    n, b, role = row['units'],row['branch'],ROLES.index(row['role'])
    a = TARGETS[b][role]
    assert row['start'] == a and row['frame'] == frames[a] and row['end'] == frames[a]['end']
    target = read(a,row['end']-a,'.text')
    assert digest(body) == row['source_body_sha256'] and len(body) == row['source_length']
    assert digest(target) == row['target_body_sha256']
    if len(body) != len(target):
        assert role == 2 and row['extent_mismatch']
        return
    refs = row['relocations']
    metrics = compare(body,target,refs)
    assert all(row[k] == v for k,v in metrics.items())
    if role < 2:
        i = (1130,408)[role]
        if n == 3:
            assert metrics['non_relocation_difference_offsets'] == [i]
            assert body[i] == 0x8b and target[i] == 0x8d
            begin = (68519,69672)[role]
            assert body == PREVIOUS[begin:begin+len(body)]
        else:
            assert metrics['relocation_qualified'] and body[i] == 0x8d
        if n == 12:
            assert all(c['relocation_qualified'] for c in row['calls'])
    if role == 2 and b and n in (2,4):
        assert len(body) == 2006 and row['relocation_qualified']
        assert row['calls'][0]['relocation_qualified']
    if metrics['relocation_qualified']:
        assert read(frames[a]['lsda'],len(row['lsda'])//2).hex() == row['lsda']
        for bad in (read(a+1,len(body),'.text'),bytes([target[0]^1])+target[1:]):
            assert not compare(body,bad,refs)['relocation_qualified']
        assert not compare(body,target,refs[1:])['relocation_qualified']


def main():
    mode = sys.argv[1:]
    assert mode in ([], ['--replay'], ['--write'])
    path, code = HERE/'records.json', HERE/'bodies.bin'
    blob, records = bytearray(), []
    print('#115', SHA)
    for n in CASES:
        if mode != ['--replay']:
            batch = collect('a', n)
            assert batch == collect('b', n)
        for j in range(6):
            if mode == ['--replay']:
                row = json.loads(path.read_bytes())['records'][len(records)]
                body = code.read_bytes()[len(blob):len(blob)+row['source_length']]
            else:
                row, body = batch[j]
                row['source_offset'] = len(blob)
            assert (row['units'],row['branch'],row['role'],row['source_offset']) == (n, int(j<3), ROLES[j%3],len(blob))
            check(row, body)
            records.append(row)
            blob.extend(body)
            print(n, hex(row['start']), hex(row['linked_va']), row['role'], len(body),
                  row.get('raw_equal_bytes'), row.get('equal_non_relocation_bytes'),
                  len(row.get('lsda',''))//2, row.get('relocation_qualified'),
                  [(hex(c['start']), c['source_length'], c.get('relocation_qualified',False)) for c in row['calls']])
        for group in (records[-6:-3], records[-3:]):
            notify, force, poll = group
            assert poll['calls'][0]['linked_va'] == notify['linked_va']
            assert notify['calls'] == force['calls']
        for x,y in zip(records[-6:-3],records[-3:]):
            assert x['symbol'] != y['symbol'] and x['linked_va'] != y['linked_va']
            if n == 12:
                assert all(c['linked_va'] != d['linked_va'] for c,d in zip(x['calls'],y['calls']))
    for f, val in [(code, bytes(blob)), (path, (json.dumps(dict(target_sha256=SHA,records=records),
                                                          sort_keys=True,separators=(',',':'))+'\n').encode())]:
        if mode == ['--write']:
            f.write_bytes(val)
        else:
            assert f.read_bytes() == val


if __name__ == '__main__':
    main()
