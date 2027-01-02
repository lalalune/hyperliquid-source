"""Build the shared freeze pass, recover both switch tables and all call slots."""
from pathlib import Path
import json
import struct
import subprocess as sp
import sys
import tempfile

Q = Path(__file__).resolve().parent
sys.path.insert(0, str(Q.parent))
import verify as v

VA = 0x2c202b0
TABLE = 0x60a730
SRC = v.ROOT/'src/action-dispatch/src/checks/freeze.rs'


def build(d):
    # Keep the previous candidate intact. Export just its Spot projection.
    native = (Q.parent/'native.rs').read_text()
    segment = native[native.index('#[derive'):native.index('#[repr(u16)]')]
    (d/'model.rs').write_text('use std::collections::BTreeSet;type User=[u8;20];\n' +
        segment.replace('    fn frozen', '    #[inline(always)] pub fn frozen'))
    (d/'layout.rs').write_bytes((Q/'layout.rs').read_bytes())
    flags = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes']
    sp.run(flags + ['--crate-name', 'types', '--crate-type=rlib', 'layout.rs'], cwd=d, check=True)
    root = flags + [str((Q/'root.rs').relative_to(v.ROOT)), '--extern', f'types={d}/libtypes.rlib']
    sp.run(root + ['--crate-type=lib', '--emit=obj', '-o', d/'root.o'], check=True)
    sp.run(root + ['--test', '-o', d/'test'], check=True)
    result = sp.check_output([d/'test', '--test-threads=1'], text=True)
    print(result.split('finished in')[0].strip())
    obj = (d/'root.o').read_bytes()
    [(names, body, fields)] = [(n,b,r) for n,b,r in v.object_functions(obj)
                              if any('12check_frozen17h' in x for x in n)]
    [encoder] = [b for n,b,_ in v.object_functions(obj)
                 if any('6encode17h' in x for x in n)]
    md = v.capstone.Cs(v.capstone.CS_ARCH_X86,v.capstone.CS_MODE_64)
    md.detail = True
    stores = [(i.operands[0].mem.disp,i.operands[1].imm)
              for i in md.disasm(encoder,0) if i.mnemonic=='mov'
              and i.operands[0].type==3 and i.operands[1].type==2]
    if not (stores == list(zip(range(0,96,16), (0,1,2,4,5,6)))):
        raise AssertionError()
    print("encoding probe",encoder.hex(),stores)
    name, = names
    rel = v.symbols(obj, name)
    if not (fields == [r[:3] for r in rel]):
        raise AssertionError()
    sections = v.sections(obj)
    data = {s['name']:v.part(obj,s) for s in sections}
    syms = list(struct.iter_unpack('<IBBHQQ', data['.symtab']))
    jumps = []
    for pos, info, add in struct.iter_unpack('<QQq',data['.rela.rodata.'+name]):
        if not (sections[syms[info >> 32][3]]['name'] == '.text.'+name):
            raise AssertionError()
        if not (pos == 4*len(jumps) and info & 0xffffffff == 2):
            raise AssertionError()
        jumps.append(add-pos)
    return body, rel, jumps


def check(target, table, body, rel, jumps):
    if not (jumps == [112,632,722,112,112]):
        raise AssertionError()
    v.switch(table, TABLE, v.TABLES[TABLE])
    if not (len(body)==1017 and len(target)==1019):
        raise AssertionError()
    if not ([r[1:3] for r in rel] == [(k,-4) for k in (2,2,9,9,2,9,2,9)]):
        raise AssertionError()
    if not ([r[0] for r in rel] == [545,613,672,869,990,996,1003,1009]):
        raise AssertionError()
    if not (rel[0][3] == rel[1][3] and 'rodata.' in rel[0][3]):
        raise AssertionError()
    if not ('4Spot4pair' in rel[2][3] and rel[3][3]=='memcmp'):
        raise AssertionError()
    if not ('unwrap_failed' in rel[5][3] == rel[7][3]):
        raise AssertionError()
    operands = [(VA+p,v.signed_target(VA,target,p)) for p in
                (0x211,0x255,0x292,0x355,0x3e0,0x3e6,0x3ed,0x3f3)]
    if not ([a for _,a in operands] == [TABLE,TABLE,0x64e7a88,0x64dfb50,
                                         0x64768d8,0x64df830,0x642fbc0,0x64df830]):
        raise AssertionError()
    # Both key dispatches use the same unsigned niche adjustment.
    for code in (target,body):
        if not (code.count(bytes.fromhex('4883ee02ba01000000480f42f2'))==1):
            raise AssertionError()
        if not (code.count(bytes.fromhex('4883ef0241b801000000490f42f8'))==1):
            raise AssertionError()
    for tag in (0,1,2,4,5,6):
        slot = 1 if tag < 2 else tag-2
        if slot == 1:
            if not (target[0x268:0x26e] == bytes.fromhex('4883f8010f85')):
                raise AssertionError()
            if not (body[632:636] == bytes.fromhex('a8010f84')):
                raise AssertionError()
            if not ((tag == 1) == bool(tag & 1)):
                raise AssertionError()
    # 20-byte copy, pair argument registers and call opcode, up to disp32.
    if not (target[0x272:0x292] == body[640:672]):
        raise AssertionError()
    if not (target[0x2c2:0x2c9] == body[722:729] == bytes.fromhex('493b96b8000000')):
        raise AssertionError()
    return operands


def run():
    image = v.load_image()
    print('RE-010 #115',v.SHA256,sp.check_output(['rustc','+1.95.0','-V'],text=True).strip())
    if not (image.exact_fde(VA) == (VA,VA+1019)):
        raise AssertionError()
    target = v.read(image,VA,1019)
    table = v.read(image,TABLE,20)
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        first = build(Path(a))
        if not (first == build(Path(b))):
            raise AssertionError()
    body, rel, jumps = first
    operands = check(target,table,*first)
    controls=[]
    for index, offsets in enumerate(([0x268,0x272,0x2c2]+[p-VA for p,_ in operands],
                                     range(0,20,4), [body.index(bytes.fromhex("4883ee02")),632,640,722])):
        for pos in offsets:
            args = [target,table,body,rel,jumps]
            args[index] = v.mutate(args[index],pos)
            try:
                check(*args)
            except (AssertionError,ValueError):
                controls.append([index,pos])
            else:
                raise ValueError((index,pos))
    result=dict(target=v.SHA256,component='action-dispatch',label='check_frozen',
                dependency=None,va=VA,end=VA+len(target),size=len(target),
                target_body_sha256=v.digest(target),source_path=str(SRC.relative_to(v.ROOT)),
                source_sha256=v.digest(SRC.read_bytes()),offset=0,length=len(body),
                body_sha256=v.digest(body),raw_equal=body==target,comparison_mode='extent-mismatch',
                source='compiler.hex',relocations=rel,target_fields=operands,
                target_table_hex=table.hex(),target_jumps=v.TABLES[TABLE],
                rust_jumps=jumps,mutations_rejected=controls)
    (Q/'comparison.json').write_text(json.dumps(result,indent=2)+'\n')
    (Q/'compiler.hex').write_text(body.hex()+'\n')
    print('953 ->',len(body),'target',len(target),'raw unequal; controls',len(controls))
    return target,body,rel,operands


if __name__=='__main__':
    run()
