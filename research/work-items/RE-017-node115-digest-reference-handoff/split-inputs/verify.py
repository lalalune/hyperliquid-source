"""Bind split-spans inputs to the actual head and length branches."""
import json
import runpy
import tempfile
from pathlib import Path

base = Path(__file__).resolve().parent.parent.relative_to(Path.cwd())
spans = runpy.run_path(str(base/'split-spans/verify.py'))
run, digest, md = (spans[k] for k in ('run','digest','md'))
prior = json.loads((base/'split-spans/results.json').read_text())
for path,h in prior['sources'].items():
    assert digest(Path(path).read_bytes())==h


def validate(rows, join):
    assert len(rows)==14
    assert [i.mnemonic for i in rows]==[
        'mov','xor','cmp','cmovae','sub','mov','sub','mov','sub','ja',
        'add','xor','mov','jmp']
    assert [i.op_str for i in rows]==[
        'rdx, qword ptr [r14 + 0x10]','ecx, ecx','rdx, r13','rcx, r13',
        'rdx, rcx','rcx, r13','rcx, rdx','r12, rbp','r12, rcx',hex(join),
        'rbp, rdx','r12d, r12d','r13, rbp',hex(join)]


def inspect(path, native):
    entries = prior['node' if native else 'rust']
    assert json.loads(json.dumps(spans['extract'](path,native)))==entries
    loads = [[int(x,16) for x in l.split()[1:5]] for l in run('readelf','-Wl',path).splitlines()
             if l.strip().startswith('LOAD ')]
    data = path.read_bytes()
    results = []
    for item in entries:
        a,e = (int(h,16) for h in item['fde'][:2])
        off, = [o+a-v for o,v,_,z in loads if v<=a and e<=v+z]
        raw = data[off:off+e-a]
        assert digest(raw)==item['fde'][2]
        start,zero,join = (0x12c,0x373,0x38f) if native else (0x13b,0x21b,0x23a)
        assert int(item['asm'][0][0],16)==a+join

        def decode(lo,hi):
            rows = list(md.disasm(raw[lo:hi],a+lo))
            assert sum(i.size for i in rows)==hi-lo
            return rows

        prefix = decode(0x11,0x26 if native else 0x2b)
        assert [i.op_str for i in prefix[:2]]==['r14, rsi','rbx, rdi']
        assert prefix[-4].op_str=='r13, qword ptr [rsi]'
        assert prefix[-1].mnemonic=='jno'
        rank = decode(prefix[-1].operands[0].imm-a,0xcf if native else 0xe2)
        assert [i.mnemonic for i in rank[-5:]]==['call','mov','mov','sub','jb']
        assert [i.op_str for i in rank[-4:-1]]==['rbp, qword ptr [r14 + 0x18]','r15, rbp','r15, rax']
        success = decode(0xf4 if native else 0x104,start)
        assert success[1].mnemonic=='je' and success[1].op_str==hex(a+zero)
        assert success[2].op_str=='r12, rax' and success[5].mnemonic=='call'
        assert success[8].op_str=='rdi, rax'
        assert success[9].op_str==('rsi, r15' if native else 'qword ptr [rsp + 8], r15')
        assert success[10].op_str=='rax, r12'
        empty = decode(zero,join)
        assert empty[0].op_str=='edi, 8'
        assert empty[1].op_str==('esi, esi' if native else 'qword ptr [rsp + 8], 0')
        for seq,op,dest in [(success,'je',join-8),(empty[:-3],'jne',start)]:
            assert seq[-1].mnemonic==op and seq[-1].op_str==hex(a+dest)
            assert seq[-1-int(native)-1].op_str=='rbp, rbp'
            if native:
                assert seq[-2].op_str=='qword ptr [rsp], rsi'
        assert {i.op_str for i in empty[-3:] if i.mnemonic=='xor'}=={
            'edx, edx','r12d, r12d','r13d, r13d'}
        block = decode(start,start+48)
        validate(block,a+join)
        masks = []
        for i in (block[9],block[13]):
            assert i.imm_size==4
            p = i.address-a-start+i.imm_offset
            masks.extend(range(p,p+4))
        controls = []
        for j in (3,12,29,47):
            bad = bytearray(raw[start:start+48])
            bad[j] ^= 1
            try:
                validate(list(md.disasm(bad,a+start)),a+join)
            except AssertionError:
                controls.append(j)
            else:
                raise ValueError(j)
        results.append(dict(fde=item['fde'],block=raw[start:start+48].hex(),
            rel32=masks,rejected=controls,asm=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
                for i in prefix+rank+success+block+empty]))
    return results


def build():
    with tempfile.TemporaryDirectory() as tmp:
        run('cargo','build','--locked','--offline','--release','--manifest-path',
            base/'history-rank/Cargo.toml','--target-dir',tmp)
        return inspect(Path(tmp)/'release/retention',False)


node = inspect(Path('artifacts/node/115/hl-node'),True)
rust = build()
assert rust==build()
assert node[0]['block']==node[1]['block']
assert node[0]['rel32']==rust[0]['rel32']
x,y = [bytes.fromhex(r['block']) for r in (node[0],rust[0])]
diffs = [i for i in range(48) if x[i]!=y[i]]
assert set(diffs)<=set(node[0]['rel32'])
test = Path('src/node115-digest-reference-handoff/tests/split_inputs.rs')
print(json.dumps(dict(target=prior['target'],sources=prior['sources'],test=digest(test.read_bytes()),
                      node=node,rust=rust,diffs=diffs),indent=2))
