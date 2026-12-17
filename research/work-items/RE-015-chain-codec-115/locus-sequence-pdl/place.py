"""Place only rustc sections with GNU ld. Resolve calls from independently checked sites."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'locus-map-completion'))
from compare import caller, image, frames, path
from replay import position

assert __debug__
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def output(*cmd):
    return subprocess.check_output(cmd,text=True)


def place(symbol, start, targets):
    obj = 'work/seq-1.o'
    [line] = [s for s in output('nm','-S',obj).splitlines() if ' t ' in s and symbol in s]
    zero,size,kind,name = line.split()
    section = '.text.'+name
    end = frames[start]['end']
    assert int(zero,16)==0 and int(size,16)==end-start
    ops = caller(start)
    for i in ops.values():
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    rel = output('objdump','-r','-j',section,obj)
    print(rel)
    records = []
    for line in rel.splitlines():
        if not line.startswith('0'):
            continue
        offset,kind,expr = line.split()
        offset = int(offset,16)
        key,addend = expr.split('-')
        assert int(addend,16)==4 and kind=='R_X86_64_PLT32'
        site = start+offset-1
        assert ops[site].mnemonic=='call' and ops[site].operands[0].imm==targets[key]
        assert targets[key] in frames
        records.append(dict(offset=offset,kind=kind,symbol=key,addend=-4,
                            call=hex(site),target=hex(targets[key])))
    assert [r['symbol'] for r in records]==list(targets)
    script = Path('work/seq.ld')
    script.write_text('SECTIONS { .body '+hex(start)+' : { *('+section+') } /DISCARD/ : { *(*) } }')
    def link(bindings):
        args = ['--defsym='+k+'='+hex(v) for k,v in bindings.items()]
        subprocess.check_call(['ld','-T',str(script),*args,'--oformat=binary',obj,'-o','work/seq.bin'])
        return Path('work/seq.bin').read_bytes()
    linked = link(targets)
    target = image.read(start,end-start)
    assert linked==target, (linked.hex(),target.hex())
    for key in targets:
        assert link(dict(targets,**{key:targets[key]+1}))!=target
    assert bytes([linked[0]^1])+linked[1:]!=target
    for r in records:
        r['resolved_hex']=linked[r['offset']:r['offset']+4].hex()
    print('raw equal',hex(start),len(linked),'rejected both shifted calls and entry corruption')
    return linked,records


def save(rows):
    data = bytearray()
    results = []
    for start,(linked,records) in rows:
        results.append(dict(target_sha256=digest,start=hex(start),end=hex(start+len(linked)),
                            source_offset=len(data),source_body_sha256=hashlib.sha256(linked).hexdigest(),
                            relocations=records))
        data.extend(linked)
    Path('work/seq.hex').write_text(data.hex()+'\n')
    Path('work/seq.json').write_text(json.dumps(results,indent=2)+'\n')
