"""Build reply drop dispatch and place both complete release functions."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
P = HERE.parent
sys.path.insert(0, str(P))
import verify as v
from verify import require


FLAG = "-Cllvm-args=-disable-branch-fold"

def build(extra=(), tests=False):
    with tempfile.TemporaryDirectory(dir=v.ROOT/'work') as d:
        d = Path(d)
        # Reuse the archived harness without modifying the earlier packet.
        roots = (P/'roots.rs').read_text(encoding="utf-8")
        start = roots.index('#[inline(never)]\nfn elapsed(')
        roots = roots[:start] + (P/'unwind/elapsed.rs').read_text(encoding="utf-8") + roots[roots.index('impl<const T: bool> Timing', start):]
        start = roots.index('#[inline(never)]\nfn release(')
        roots = roots[:start] + (HERE/'hooks.rs').read_text(encoding="utf-8") + roots[roots.index('#[inline(never)]\nfn clock(',start):]
        roots = roots.replace('../../../src/', str(v.ROOT/'src') + '/')
        (d/'roots.rs').write_text(roots, encoding="utf-8")
        (d/'slots.rs').write_text((P/'slots.rs').read_text(encoding="utf-8"), encoding="utf-8")
        lib = str(d/'libslots.rlib')
        subprocess.run(['rustc', *v.FLAGS, *extra, '--crate-type=rlib', 'slots.rs', '-o', lib], cwd=d, check=True)
        subprocess.run(['rustc', *v.FLAGS, *extra, '--extern', 'slots='+lib, 'roots.rs',
                        '--emit=obj', '-o', 'roots.o'], cwd=d, check=True)
        if tests:
            cases = (P/"cases.rs").read_text(encoding="utf-8").replace("t.ticks += 1;", "t.ticks += 1; checkpoint(t.ticks);")
            cases = cases.replace("TRACE.with_borrow_mut(|t| t.records", "checkpoint(3); TRACE.with_borrow_mut(|t| t.records")
            (d/"cases.rs").write_text(cases + (HERE/"drops.rs").read_text(encoding="utf-8"), encoding="utf-8")
            subprocess.run(["rustc", *v.FLAGS, *extra, "--extern", "slots="+lib, "roots.rs",
                            "--test", "-o", "cases"], cwd=d, check=True)
            subprocess.run(["./cases", "--test-threads=1"], cwd=d, check=True)
        return v.Object((d/'roots.o').read_bytes())


def selector(obj):
    [(s,idx,value,length)] = [r for r in obj.functions if r[0].startswith('_ZN5roots7release17h')]
    section = '.text.' + s
    raw = obj.data[section]
    require(obj.sections[idx]['name'] == section and value == 0 and length == len(raw), 'symbol')
    return section, raw, list(obj.relocations(section))


def place(raw, refs, base, ends):
    require(len(refs) == 2, 'count')
    body = bytearray(raw)
    for (off,k,s,a), (field,label), dest in zip(refs,[(10,'error'),(15,'other')],ends):
        require((off,k,a) == (field,4,-4) and s.startswith('.text._ZN5roots13release_'+label+'17h')
                and raw[off-1:off+4] == b'\xe9'+bytes(4), 'branch operand')
        struct.pack_into('<i',body,off,dest+a-(base+off))
    return bytes(body)


def main():
    node = v.read_target(v.NODE.read_bytes())
    original = build()
    obj, repeat = build([FLAG],True), build([FLAG])
    section, raw, refs = selector(obj)
    require(selector(obj) == selector(repeat), 'build drift')
    report = dict(target=v.SHA,flags=v.FLAGS+[FLAG],section=section,raw=raw.hex(),
                  source_sha256=v.digest(raw),relocations=refs,default=selector(original)[1].hex())
    print('RE-010',v.SHA,'default bytes',len(selector(original)[1]))
    for base, ends in [(0x2c820a0,[0x2c94f00,0x2c9b9d0]),(0x5620aa0,[0x5630000,0x56374e0])]:
        _,end = node.exact_fde(base)
        off = node.offset(base)
        target = node.blob[off:off+end-base]
        require(len(target) == len(raw) == 19, 'extent')
        placed = place(raw,refs,base,ends)
        require(placed == target, 'placed selector')
        edges = [node.exact_fde(a) for a in ends]
        require([b-a for a,b in edges] == [842,513], 'downstream FDEs')
        for index in (2,4,8,10,15):
            bad = bytearray(target)
            bad[index] ^= 1
            require(placed != bad, 'accepted mutation')
        require(place(raw,refs,base,ends[::-1]) != target, 'swapped destinations')
        count = sum(a==b for a,b in zip(raw,target))
        print(hex(base),'raw',count,'placed',len(placed),'six controls rejected')
        report[hex(base)] = dict(offset=off,raw_equal=count,bytes=target.hex(),
                                 placed=placed.hex(),sha256=v.digest(target),edges=edges)
    for name,(base,_,length) in v.SWITCHES.items():
        _,body,_,relocs = obj.function(name)
        require(obj.function(name) == repeat.function(name), 'caller drift')
        [r] = [r for r in relocs if r['symbol'] == section]
        require((r['kind'],r['addend']) == (4,-4), 'caller relocation')
        pc = base+length-19
        off = node.offset(pc)
        call = node.blob[off:off+5]
        dest = 0x5620aa0 if name == 'timed' else 0x2c820a0
        field = r['offset']
        require(body[field-1:field+4] == b'\xe8'+bytes(4) and len(body)-field == 18,'site')
        require(call == body[field-1:field]+struct.pack('<i',dest+r['addend']-(pc+1)), 'call')
        print(name,hex(pc),call.hex(),'router bytes',len(body),'target',length)
        report[name] = dict(pc=hex(pc),call=call.hex(),relocation=r,size=len(body),target=length)
    (HERE/'results.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")


if __name__ == '__main__':
    main()
