"""#115 sequence visitor through both RawVec growth helpers."""
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent/'string-buffer-words/check.py'))
common['inspect_target']([
    (0x16ef140, 0x16ef30d, 'c9765d8b696aaa6e660754c04190ceb95884665e8754a155235888c36acf95bd'),
    (0x141e080, 0x141e0db, 'f4c7ae45a1ea8d7a9bbcf7ee9fc52de04e21a65b6574bd82455416dabd1a5559'),
    (0x141e0e0, 0x141e162, '60fdcd463a8bf08751d885ddb6c150caeb569ba71178058a6f51e5e6df55fa8f')
], 0x1702da3, {0x64df688: 0x141e080, 0x64df480: 0x6355830, 0x64df588: 0x635a7a0,
               0x64df4a0: 0x635de30, 0x64df8c0: 0x64040e8, 0x64df8c8: 0x64040c0})

image = common['image']
# cmp rax,9 and mov r14d,8 after doubling at 0x141e091
assert image[0x141d095:0x141d0a3].hex() == '4883f80941be080000004c0f43f0'
threshold = image[0x141d098]
minimum = image[0x141d09b]
lengths = sorted(set(range(1025)) | {2**k+i for k in range(10,21) for i in (-1,0,1)})
for rows in common['build'](here/'probe.rs', list(map(str, lengths))):
    cap = 0
    shared = 0
    for n, row in zip(lengths, rows):
        while cap < n:
            cap = minimum if cap*2 < threshold else cap*2
        count, actual, table, parity, length, owner, meta, release = map(int,row.split())
        assert count == length == n and actual == release == cap
        if not n:
            assert (table,parity,owner,meta) == (0x6403fc0,1,0,0)
        elif n < cap:
            assert (table,owner,meta) == (0x6404008,88,1)
            shared += 1
        else:
            assert (table,owner,meta) == ((0x64040c0 if parity else 0x64040e8),1,0)
        if n < 11 or n >= 1023:
            print(row)
    assert int(rows[1].split()[1]) != 1
    assert int(rows[8].split()[2]) != 0x6404008
    assert int(rows[9].split()[-1]) != 8
    print('success and failure pairs',len(rows),'shared',shared,'full',len(rows)-shared-1,
          'static 1; rejected exact reserve, shared at 8, stale release at 9')

# Bind a separate monomorphization with no other Vec producer to the linked helper.
import json
import tempfile
from subprocess import check_output

link = Path('research/work-items/RE-002-node115-rawvec-layout-link')
record = next(r for r in json.loads((link/'linked-comparison.json').read_text(encoding="utf-8"))['records']
              if r['id'] == 'node115-std-141e080')
offset = record['offset']
linked = (link/'linked-code.bin').read_bytes()[offset:offset+record['length']]
target = image[0x141d080:0x141d0db]
assert linked == target
print('linked helper', len(linked), linked.hex())
assert all(target != linked[:i]+bytes([x^1])+linked[i+1:] for i,x in enumerate(linked))


def compiled_edge():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        flags = ['rustc', '--edition=2021', '-Copt-level=3']
        lib = tmp+'/libdecoder.rlib'
        check_output(flags+['--crate-name=node115_raw_hex_decoder','--crate-type=rlib',
                           common['src']/'lib.rs','-o',lib])
        obj = tmp+'/edge.o'
        check_output(flags+['--crate-type=lib','--emit=obj',here/'edge.rs','--extern',
                            'node115_raw_hex_decoder='+lib,'-o',obj])
        asm = check_output(['objdump','--insn-width=16','-dr','-Mintel',obj],text=True)
        body = asm.split('<sequence>:\n')[1].rstrip()
        assert '5b: R_X86_64_GOTPCREL\t'+record['source_symbol']+'-0x4' in body
        assert 'mov    r14,QWORD PTR [rip+0x0]' in body and 'call   r14' in body
        return body


output = compiled_edge()
assert output == compiled_edge()
print('two equal sequence disassemblies, rejected 91 helper mutations')
print(output)
