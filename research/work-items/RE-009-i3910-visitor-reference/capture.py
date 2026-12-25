#!/usr/bin/env python3
"""Check actual linked Rust symbols in addition to the unmodified reference comparator."""
import json
from pathlib import Path
import struct
import sys

from predict import HERE, WORK, START, WIDTH, check, one, sha, image

sys.path.insert(0,str(WORK / 'RE-009-i3910-storage-reference-check'))
import verify
import refs

uc = refs.uc


def put(path, data):
    path.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')


def masked(raw, fields):
    return refs.raw_equal.closure.masked(raw,[(o,4) for o in fields])


class Linked:
    def __init__(self, folder, name):
        self.name = name
        self.exe = uc.Image((folder/name).read_bytes())
        self.objs = [uc.Object(p.read_bytes()) for p in sorted(folder.glob(name+'.'+name+'.*.rcgu.o'))]
        self.ptr = {}
        s = self.exe.secs['.rela.dyn']
        for at,info,add in struct.iter_unpack('<QQq',self.exe.data[s['offset']:s['offset']+s['size']]):
            if info & 0xffffffff == 8:
                self.ptr[at] = add
        self.names = {}
        for sym,a in self.exe.symbols.items():
            self.names.setdefault(a, set()).add(refs.plain(sym))

    def dest(self, va, off):
        word = struct.unpack('<i',self.exe.body(va+off,4))[0]
        place = va+off+4+word
        return place,self.ptr.get(place,place)

    def chain(self, addr, shapes, role):
        result = []
        for label in ('extend','bridge','consume'):
            if label=='extend':
                offset = 151
            else:
                offset = one(k for k,v in previous['fields'] if v==label)
            _,addr = self.dest(addr,offset)
            shape = shapes[label]
            body = bytes.fromhex(shape['raw'])
            n = self.exe.fdes[addr]['end']-addr
            code = self.exe.body(addr,n)
            same = n==len(body) and masked(code,[f[0] for f in shape['fields']])==body
            result.append(dict(function=label,linked=hex(addr),size=n,want=len(body),same=same,
                               names=sorted(self.names[addr])))
            if not same:
                # The consumer loop is in this bridge in the combined probe.
                # Qualify the row layout, without accepting the bridge's bytes.
                check(label=='bridge', 'unexpected mismatch above the bridge')
                ops = image.instructions(code,addr)
                size = WIDTH[role]
                pair = [one(i for i in ops if i.mnemonic=='add' and i.op_str==text)
                        for text in (f'r15, {size:#x}',f'rbx, -{size:#x}')]
                result[-1].update(stride=size,body=code.hex(),
                                  updates=[i.address-addr for i in pair])
                break
            previous = shape
        return result

    def inspect(self, target, row, prediction, data):
        lane, size = prediction['lane'], row['bytes']
        home = int(row['start'],16)
        raw = bytes.fromhex((data['visitor'] if lane=='delete' else data['functions'])[lane]['raw'])
        obj,name,sec,at = one((obj,s,sec,at) for obj in self.objs for names,sec,at,n in obj.functions()
                              if n==size for s in names if refs.plain(s)==row['symbol'])
        body,masks = obj.body(sec,at,size)
        check(raw==body and sha(raw)==prediction['object_sha256']==row['sha256'], 'compiler root')
        relas = [(pos-at,k,add) for pos,(k,_,add) in sorted(obj.relocations(sec).items())
                 if at<=pos<at+size]
        check(relas==[(f['offset'],f['kind'],-4) for f in prediction['fields']], 'compiler RELA order')
        start = self.exe.symbols[name]
        code = self.exe.body(start,size)
        check(uc.same_code(body,masks,code) and obj.relaxed(sec,at,body,code), 'linked root')
        want = target.elf.frame(home)
        record = dict(start=row['start'],program=self.name,linked=hex(start),symbol=row['symbol'],
                      raw=raw.hex(),linked_hex=code.hex(),
                      object_unwind=uc.cause(obj.frame(sec,at),want),
                      linked_unwind=uc.cause(self.exe.frame(start),want),children=[])
        folds = set()
        for f in row['fields']:
            if f['class']!='code':
                continue
            c = f['compiled']
            cell,child = self.dest(start,f['offset'])
            check((cell in self.ptr)==(f['kind']==9),'linked call form')
            check(c['function'] in self.names[child], 'linked symbol '+str((f['offset'],child,c['function'])))
            check(self.exe.fdes[child]['end']-child==c['size'], 'callee FDE')
            piece = self.exe.body(child,c['size'])
            check(sha(masked(piece,c['fields']))==c['sha256'],'linked callee shape')
            record['children'].append(dict(offset=f['offset'],cell_or_entry=hex(cell),entry=hex(child),
                                           name=c['function'],size=c['size'],linked_sha256=sha(piece)))
            if '5apply' in c['function']:
                folds.add(child)
        if lane!='delete':
            record['subcalls'] = self.chain(one(folds),data['driver'][lane],lane)
        return record


def capture(out):
    # Compare only after predict.py has written every predicted byte.
    plan = json.loads((out/'prediction.json').read_text())
    pred = (out/'predicted.bin').read_bytes()
    check(sha(pred)==plan['sha256'] and plan['target']==uc.SHA256, 'frozen prediction')
    data = json.loads((HERE/'inputs.json').read_text())
    target = refs.Target()
    actual = b''.join(target.elf.body(int(r['start'],16), r['bytes']) for r in plan['rows'])
    check(actual==pred, 'frozen prediction differs')
    scans, delete = out/'scanners',out/'delete'
    library = refs.placer.library()
    rows, candidates, links = [], [], []
    for folder,name,lanes in [(scans,'probe',tuple(START)[:3]),(delete,'linked',('delete',))]:
        program = Linked(folder,name)
        found = refs.windows(folder,target,[START[k] for k in lanes],library)
        for row in found:
            row['harness'] = 'visitor-reference/'+folder.name
            verify.check(target,row)
            row.pop('body')
            candidates.append(row)
        for lane in lanes:
            planned = one(r for r in plan['rows'] if r['lane']==lane)
            chosen = one(r for r in found if r['start']==planned['start'] and
                         all(f['class'] in refs.SAME for f in r['fields']))
            check(lane!='delete' or 'erase_slot' in chosen['symbol'], 'slot identity')
            links.append(program.inspect(target,chosen,planned,data))
            rows.append(chosen)
    bad = one(r for r in candidates if r not in rows)
    check('erase_account' in bad['symbol'] and
          [f['offset'] for f in bad['fields'] if f['class'] not in refs.SAME]==[37], 'account control')
    print('same-length account sibling refused at +0x25')
    put(out/'links.json', links)
    put(out/'rejected.json', bad)
    put(out/'records.json', rows)
    print(verify.summary(rows))
    for link in links:
        print(link['start'],link['object_unwind'],link['linked_unwind'],
              [(s['function'],s['size'],s['same']) for s in link.get('subcalls',[])])


if __name__=='__main__':
    capture(Path(sys.argv[1]).resolve())
