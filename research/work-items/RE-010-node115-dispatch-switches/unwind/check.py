"""Compare three dispatch LSDA call-site tables against fresh Rust objects."""
import bisect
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


def build():
    with tempfile.TemporaryDirectory(dir=v.ROOT/'work') as d:
        d = Path(d)
        # Reuse the archived harness without modifying the earlier packet.
        roots = (P/'roots.rs').read_text(encoding="utf-8")
        start = roots.index('#[inline(never)]\nfn elapsed(')
        roots = roots[:start] + (HERE/'elapsed.rs').read_text(encoding="utf-8") + roots[roots.index('impl<const T: bool> Timing', start):]
        roots = roots.replace('../../../src/', str(v.ROOT/'src') + '/')
        (d/'roots.rs').write_text(roots, encoding="utf-8")
        (d/'slots.rs').write_text((P/'slots.rs').read_text(encoding="utf-8"), encoding="utf-8")
        lib = str(d/'libslots.rlib')
        subprocess.run(['rustc', *v.FLAGS, '--crate-type=rlib', 'slots.rs', '-o', lib], cwd=d, check=True)
        subprocess.run(['rustc', *v.FLAGS, '--extern', 'slots='+lib, 'roots.rs',
                        '--emit=obj', '-o', 'roots.o'], cwd=d, check=True)
        return v.Object((d/'roots.o').read_bytes())


def native(n, base, size):
    h = n.named['.eh_frame_hdr']['address']
    def read(a, count):
        i = n.offset(a)
        return n.blob[i:i+count]
    def rel(a):
        return a + struct.unpack('<i', read(a, 4))[0]
    require(read(h, 4).hex() == '011b033b', 'hdr')
    row = h + 12 + 8 * bisect.bisect_left(n.starts, base)
    start, delta = struct.unpack('<ii', read(row, 8))
    f = h + delta
    c = f+4-struct.unpack('<I', read(f+4, 4))[0]
    require(start+h == rel(f+8) == base and read(f+12, 5) == struct.pack('<IB', size, 4), 'fde')
    require(read(c+8, 5) == b'\x01zPLR' and read(c+23, 2) == b'\x1b\x1b', 'cie')
    l = rel(f+17)
    raw = read(l, read(l+2, 1)[0]+7)
    return raw, dict(fde=hex(f), cie=read(c, 32).hex(), frame=read(f, 84).hex(), lsda=hex(l))


def table(o, name):
    sym, body, _, _ = o.function(name)
    section = '.gcc_except_table.' + sym
    refs = list(o.relocations('.eh_frame'))
    [pc] = [x for x,k,s,a in refs if (k,s,a) == (2,'.text.'+sym,0)]
    require((pc+9,2,section,0) in refs and
            o.data['.eh_frame'][pc+4:pc+9] == struct.pack('<IB',len(body),4), 'frame binding')
    return o.data[section]


def audit(raw, body, base, methods, old=False):
    require(raw[:2] == b'\xff\x9b' and raw[3] == 1 and raw[2]+7 == len(raw) and
            raw[5+raw[4]:] == b'\x7f'+bytes(len(raw)-6-raw[4]), 'action filter')
    stream = iter(raw[5:5+raw[4]])
    def uleb():
        value = 0
        for shift in range(0, 35, 7):
            b = next(stream)
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError('uleb')
    rows = []
    while (first := next(stream, None)) is not None:
        start = first if first < 128 else (first & 127) + (uleb() << 7)
        rows.append([start, start+uleb(), uleb(), uleb()])
    calls = {}
    for pc, ins in v.decode(body,base).items():
        if ins.mnemonic != 'call':
            continue
        off = pc-base
        name = methods.get(v.dest(ins) if base else off+ins.size-4,'other')
        pads = [p for a,b,p,_ in rows if a <= off and off+ins.size <= b]
        if old and name == "elapsed" and not pads:
            pads = [None]
        [pad] = pads
        if name in ('clock','elapsed','release','_Unwind_Resume','panic_in_cleanup'):
            calls.setdefault(name, []).append([off,off+ins.size,pad])
        else:
            require(pad == 0, 'unexpected handler pad')
    start, end = calls['clock']
    [elapsed] = calls['elapsed']
    [release] = calls['release']
    [panic] = calls['panic_in_cleanup']
    [resume] = calls['_Unwind_Resume']
    cleanup = end[2]
    require(start[2] == resume[2] == panic[2] == 0 and cleanup and
            (elapsed[2] in (0,None) if old else elapsed[2] == cleanup), 'timer cleanup')
    require(release[2] == panic[0] and rows[-2:] ==
            [[cleanup+3,release[1],panic[0],1],[release[1],len(body),0,0]], 'nested cleanup')
    require([end[0]-5, end[1] if old else elapsed[1],cleanup,0] in rows, 'timer range')
    return dict(raw=raw.hex(), rows=rows, calls=calls, tail=body[cleanup:].hex())


def main():
    node = v.read_target(v.NODE.read_bytes())
    original = v.Object(v.compile_roots())
    obj, repeat = build(), build()
    v.DECODER.detail = True
    report = dict(sha=v.SHA, flags=v.FLAGS)
    for name,(base,_,size) in v.SWITCHES.items():
        rec, body, _ = v.switch(node,obj,name,0)
        refs = rec['relocations']
        require(obj.function(name) == repeat.function(name) and table(obj,name) == table(repeat,name), 'drift')
        require(body == original.function(name)[1], 'text drift')
        raw, data = native(node,base,size)
        offset = node.offset(base)
        target = node.blob[offset:offset+size]
        methods = {int(r['target_va'],0):r['method'] for r in refs}
        source = {r['offset']:r['method'] for r in refs}
        before = audit(table(original,name),body,0,source,True)
        after = audit(table(obj,name),body,0,source)
        actual = audit(raw,target,base,methods)
        for pos,reason in [(13,'nested cleanup'),(5+raw[4],'action filter')]:
            bad = bytearray(raw)
            bad[pos] ^= 1
            try:
                audit(bytes(bad),target,base,methods)
            except ValueError as exc:
                require(str(exc) == reason, str(exc))
            else:
                raise ValueError('accepted corruption')
        [pc] = [x for x,k,s,a in obj.relocations(".eh_frame") if s == ".text."+rec["source_symbol"]]
        frame = obj.data[".eh_frame"][pc-8:pc+76]
        require(frame[:4] == bytes.fromhex("50000000"), "frame extent")
        data["source_frame"] = frame.hex()
        if name == "central":
            require(frame[21:] == bytes.fromhex(data["frame"])[21:] and table(obj,name) == raw, "central unwind")
            print("central CFI 63/63")
        data.update(target=actual,before=before,after=after,text=v.digest(body))
        report[name] = data
        print(name, 'LSDA equal bytes before/after',*[sum(x==y for x,y in zip(raw,t))
              for t in (table(original,name),table(obj,name))], '/',len(raw),'two controls rejected')
    (HERE/'tables.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")


if __name__ == '__main__':
    main()
