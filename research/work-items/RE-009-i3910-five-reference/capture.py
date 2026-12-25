#!/usr/bin/env python3
"""Three programs. Keep every admissible fold comparison and check real linked edges."""
import json
from pathlib import Path
import struct
import sys

from predict import HERE, WORK, GROUP, FOLDS, DELETE, BATCH, check, one, sha, image

sys.path.insert(0,str(WORK/'RE-009-i3910-storage-reference-check'))
import verify
import refs

uc = refs.uc


def dump(folder,name,data):
    (folder/name).write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')


def mask(raw,offsets):
    return refs.raw_equal.closure.masked(raw,[(o,4) for o in offsets])


class Linked:
    def __init__(self,folder,name,crate):
        self.exe = uc.Image((folder/name).read_bytes())
        self.objects = [uc.Object(p.read_bytes()) for p in sorted(folder.glob(name+'.'+crate+'.*.rcgu.o'))]
        self.labels = {}
        for key,value in self.exe.symbols.items():
            self.labels.setdefault(value,set()).add(refs.plain(key))
        self.dynamic = {}
        s = self.exe.secs['.rela.dyn']
        for at,info,add in struct.iter_unpack('<QQq',self.exe.data[s['offset']:s['offset']+s['size']]):
            if info & 0xffffffff==8:
                self.dynamic[at] = add

    def edge(self,addr,off):
        key = image.at_target(self.exe.body(addr+off,4),addr+off,0)
        return self.dynamic.get(key,key)

    def root(self,raw,at=None):
        rows = []
        for obj in self.objects:
            for names,sec,off,size in obj.functions():
                if len(raw)!=size or obj.body(sec,off,size)[0]!=raw:
                    continue
                for symbol in names:
                    value = self.exe.symbols.get(symbol)
                    if value is not None and (at is None or at==value):
                        rows.append((obj,sec,off,symbol,value))
        return one(rows)

    def record(self, row, plan, source, target):
        va = int(row['start'],16)
        item = one(r for r in plan['rows'] if r['start']==row['start'])
        role = item['role']
        where = None
        support = {}
        if va in FOLDS:
            lane = role.removesuffix('_fold')
            code = source['functions'][lane]
            raw = bytes.fromhex(code['raw'])
            _,_,_,caller,addr = self.root(raw)
            check(refs.plain(caller)==refs.plain(code['symbol']), 'caller symbol')
            calls = plan['scans'][lane]['calls']
            where = one({self.edge(addr,o) for o in calls})
            check(mask(self.exe.body(addr,len(raw)),[f[0] for f in code['fields']])==raw,'linked scan')
            support = dict(scanner=hex(addr),name=refs.plain(caller),calls=calls)
        inputs = source['functions'][role] if va in FOLDS else source[role]
        raw = bytes.fromhex(inputs['raw'])
        obj,sec,off,symbol,addr = self.root(raw,where)
        check(refs.plain(symbol)==row['symbol'],'wrong object root')
        rels = [(p-off,k,add) for p,(k,_,add) in sorted(obj.relocations(sec).items())
                if off<=p<off+len(raw)]
        check(rels==[(f['offset'],f['kind'],-4) for f in item['fields']], 'RELA')
        linked = self.exe.body(addr,len(raw))
        check(mask(linked,[s[0] for s in rels])==raw and sha(raw)==row['sha256'],'root bytes')
        children = []
        for f in row['fields']:
            c = f['compiled']
            if 'function' not in c or f['class']=='symbol':
                continue
            cell = image.at_target(linked,addr,f['offset'])
            check((cell in self.dynamic)==(f['kind']==9),'linked addressing mode')
            entry = self.edge(addr,f['offset'])
            check(c['function'] in self.labels[entry], 'linked callee name')
            n = self.exe.fdes[entry]['end']-entry
            code = self.exe.body(entry,n)
            check(n==c['size'] and sha(mask(code,c['fields']))==c['sha256'], 'linked callee code')
            child = dict(offset=f['offset'],role=c['function'],linked=hex(entry),
                         size=n,linked_sha256=sha(code),slot_or_entry=hex(cell))
            if va in FOLDS:
                # The standalone 790-byte Rayon bridge is different in this
                # combined link. Its inlined row loop still identifies the type.
                bridge = self.edge(entry,172)
                b = self.exe.body(bridge,self.exe.fdes[bridge]['end']-bridge)
                ops = image.instructions(b,bridge)
                sizes = set((40,88,96))
                width = one(w for w in sizes if all(
                    any(i.mnemonic=='add' and i.op_str==text for i in ops)
                    for text in (f'r15, {w:#x}',f'rbx, -{w:#x}')))
                check(width==dict(account=96,contract=40,slot=88)[lane],'linked lane')
                child.update(bridge=hex(bridge),bridge_size=len(b),width=width,
                             bridge_sha256=sha(b),extend=code.hex())
            children.append(child)
        want = target.elf.frame(va)
        return dict(start=hex(va),role=role,symbol=refs.plain(symbol),linked=hex(addr),
                    caller=support,code=linked.hex(),raw=raw.hex(),children=children,
                    object_unwind=uc.cause(obj.frame(sec,off),want),
                    linked_unwind=uc.cause(self.exe.frame(addr),want))


def capture(out,scan,acct,batch):
    data = json.loads((HERE/'inputs.json').read_text())
    plan = json.loads((out/'prediction.json').read_text())
    frozen = (out/'predicted.bin').read_bytes()
    check(sha(frozen)==plan['sha256'] and plan['target']==uc.SHA256,'prediction')
    target = refs.Target()
    actual = b''.join(target.elf.body(int(r['start'],16),r['size']) for r in plan['rows'])
    check(actual==frozen,'placed bytes differ')
    print('five placed bodies',len(frozen),sha(frozen))
    lib = refs.placer.library()
    records,links,matrix = [],[],[]
    for folder,name,crate,wanted,tag in ((scan,'probe','probe',FOLDS,'folds'),
                                         (acct,'linked','db_table_delete',(DELETE,),'account'),
                                         (batch,'linked','linked',(BATCH,),'batch')):
        rows = refs.windows(folder,target,wanted,lib)
        program = Linked(folder,name,crate)
        for row in rows:
            row.pop('body')
            row['harness'] = 'five-reference/'+tag
            verify.check(target,row)
        for va in wanted:
            copies = [r for r in rows if r['start']==hex(va)]
            check(len(copies)==(3 if va in FOLDS else 1),'object multiplicity')
            check(all(r==copies[0] for r in copies),'different comparator records')
            # The three fold symbols differ only by Rust hashes here. Use
            # the two real incoming calls for the independent lane check.
            row = copies[0]
            record = program.record(row,plan,data,target)
            records.append(row)
            links.append(record)
            print(hex(va),record['role'],len(copies),'candidates',record['object_unwind'],record['linked_unwind'])
        if wanted==FOLDS:
            for link in links:
                for va in FOLDS:
                    matrix.append(dict(linked=link['linked'],role=link['role'],target=hex(va),
                                       direct_comparator=True,incoming=hex(va)==link['start']))
    dump(out,'records.json',records)
    dump(out,'links.json',links)
    dump(out,'matrix.json',matrix)
    print(verify.summary(records))


if __name__=='__main__':
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
