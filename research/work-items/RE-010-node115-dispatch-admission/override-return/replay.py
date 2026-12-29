"""Check both full object bodies, their call fields and the success bypass."""
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

Q = Path(__file__).resolve().parent
sys.path.insert(0, str(Q.parent))
import verify as v

SRC = Path('src/action-dispatch/tests/override_admission/native.rs')
LOC, RES, CMP = 0x24cd450, 0x2a8ab70, 0x64dfb50
md = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
md.detail = True


def build():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/'resolve.o'
        sp.run(['rustc','+1.95.0','--crate-name','resolve','--edition=2021','-O',
                '-Coverflow-checks=yes','--crate-type=lib','--emit=obj',SRC,'-o',path],check=True)
        obj = path.read_bytes()
    result = {}
    for names, body, fields in v.object_functions(obj):
        name, = names
        rel = v.symbols(obj,name)
        assert fields == [r[:3] for r in rel]
        label, = [s for s in ('locate','resolve') if f'{len(s)}{s}17h' in name]
        result[label] = name,body,rel
    return result


def verify(va, raw, body, rel, helper):
    if va == LOC:
        offsets = [68,227,272,384,430]
        assert rel == [(p,9,-4,'memcmp') for p in offsets]
        assert len(raw) == len(body) == 477
        mask = {i for p in offsets for i in range(p,p+4)}
        assert all(i in mask or x==y for i,(x,y) in enumerate(zip(raw,body)))
        goals = [CMP]*5
    else:
        assert len(raw)==741 and len(body)==742
        offsets = [0x5b,0x117,0x263]
        assert rel == [(95,9,-4,'memcmp'),(275,4,-4,'.text.'+helper),(618,4,-4,'.text.'+helper)]
        goals = [CMP,LOC,LOC]
        for data, fields in [(raw,offsets),(body,[95,275,618])]:
            ins = list(md.disasm(data,0))
            assert sum(i.size for i in ins)==len(data)
            load, = [i for i in ins if i.address+i.size==fields[0]+4]
            assert load.mnemonic=='mov' and load.reg_name(load.operands[1].mem.base)=='rip'
            base = 'rax' if data is raw else 'rcx'
            stores = [(i.operands[0].mem.disp,i.operands[0].size) for i in ins
                      if i.mnemonic.startswith('mov') and i.operands[0].type==3
                      and i.reg_name(i.operands[0].mem.base)==base]
            assert stores[-3:]==[(17,4),(1,16),(0,1)]
            calls = [i for i in ins if i.mnemonic=='call']
            assert len(calls)==4 and calls[0].op_str==calls[2].op_str==load.op_str.split(',')[0]
            assert [i.address+1 for i in calls[1::2]]==fields[1:]
            assert all(i.bytes[0]==0xe8 for i in calls[1::2])
    assert [v.signed_target(va,raw,p) for p in offsets]==goals
    return list(zip(offsets,goals))


def caller(raw, start, slot, miss, join):
    call,cmp,branch,tail,store,head,jump = md.disasm(raw,start)
    assert call.mnemonic=='call' and call.operands[0].imm==RES
    assert cmp.mnemonic=='cmp' and cmp.operands[1].imm==1 and cmp.operands[0].size==1
    assert branch.mnemonic=='jne' and branch.operands[0].imm==miss
    for i,o,d,n in [(cmp,0,slot,1),(tail,1,slot+17,4),(head,1,slot+1,16)]:
        op=i.operands[o]
        assert op.size==n and i.reg_name(op.mem.base)=='rsp' and op.mem.disp==d
    assert tail.mnemonic==store.mnemonic=='mov' and tail.operands[0].reg==store.operands[1].reg
    assert head.mnemonic=='movdqu' and jump.mnemonic=='jmp' and jump.operands[0].imm==join


def reject(fn, data, positions):
    for pos in positions:
        try:
            fn(v.mutate(data,pos))
        except (AssertionError,ValueError):
            continue
        raise ValueError(pos)
    return list(positions)


image = v.load_image()
print(v.SHA256,sp.check_output(['rustc','+1.95.0','-V'],text=True).strip())
roots = build()
assert roots==build()
results, callers, code = [], [], b''
for label,va,size in [('resolve',RES,741),('locate',LOC,477)]:
    assert image.exact_fde(va)==(va,va+size)
    raw=v.read(image,va,size)
    symbol,body,rel=roots[label]
    check=lambda data: verify(va,data,body,rel,roots['locate'][0])
    targets=check(raw)
    controls=reject(check,raw,[p for p,_ in targets]+([0] if va==LOC else [0x2c6,0x2cd]))
    print(label,len(raw),len(body),targets,'raw equal',raw==body)
    results.append(dict(target=v.SHA256,component='action-dispatch',dependency='rust-alloc' if va==LOC else None,
        label=label,va=va,end=va+size,size=size,target_body_sha256=v.digest(raw),
        source_path=str(SRC),source_sha256=v.digest(SRC.read_bytes()),source='compiler.hex',
        offset=len(code),length=len(body),body_sha256=v.digest(body),symbol=symbol,relocations=rel,
        target_fields=targets,raw_equal=body==raw,mutations_rejected=controls,
        comparison_mode='extent-mismatch' if va==RES else 'relocation-only',
        raw_equal_bytes=None if va==RES else sum(a==b for a,b in zip(body,raw))))
    code+=body
for arm,start,slot,miss,join in [(35,0x2c0a633,0,0x2c0a654,0x2c0a735),
                                  (37,0x2c13e92,64,0x2c13eb1,0x2c13f7c)]:
    raw=v.read(image,start,miss-start)
    check=lambda data: caller(data,start,slot,miss,join)
    check(raw)
    controls=reject(check,raw,[1,4,len(raw)-1])
    callers.append(dict(arm=arm,start=start,hex=raw.hex(),miss=miss,join=join,mutations_rejected=controls))
    print('arm',arm,'bypass',hex(join))
(Q/'compiler.hex').write_text(code.hex()+'\n', encoding="utf-8")
(Q/'comparison.json').write_text(json.dumps(dict(bodies=results,callers=callers),indent=2)+'\n', encoding="utf-8")
