"""Narrow operand sets using only compiler sections and disjoint callers."""
from functools import lru_cache
from pathlib import Path
import json
import struct
import capstone
from blind import ROOT, spans, require, digest, refs

HEIGHT, PLACE = 0x57c49f0, 0x57c5120
LOOKUP, FORWARD, GROUP = 0x5b57740, 0x5b57860, 0x5b57a00
DEBUG = {0x3d5ca00, 0x57e9350}
LINES = ROOT/'research/work-items/RE-009-i3910-archive-lines'


def helpers(node):
    """Group by compiler section length. Ignore all supplied target addresses."""
    meta=json.loads((LINES/'records.json').read_text())
    raw=(LINES/'bodies.bin').read_bytes()
    hits={}
    for row in meta['records']:
        n=row['comparison']['bytes']
        if n not in (355,477,578,712,819) or n in hits:
            continue
        off=row['source_offset']
        body=raw[off:off+n]
        fields=[(f['offset'],f['width']) for f in row['relocations']]
        require(digest(body)==row['source_body_sha256'] and len(body)==n,'line source')
        require(all(w==4 and body[a:a+4]==bytes(4) for a,w in fields),'line placeholders')
        hits[n]=[a for a in node.by_head[0][n,b''] if not node.is_measured(a)
                 and refs.uc.same_code(body,fields,node.target.body(a,n))]
    return hits


def witnesses(node):
    """The index, block and group calls are never potential evidence for themselves."""
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail=True

    @lru_cache(None)
    def external(a,offset):
        require(a not in spans and not node.is_measured(a+offset),'measured caller')
        n=node.target.fdes[a]['end']-a
        require(not any(a<b+k and b<a+n for b,(k,_) in spans.items()),'overlap')
        for ins in cs.disasm(node.target.body(a,n),a):
            if ins.address!=a+offset:
                continue
            if ins.mnemonic in ('call','jmp') and ins.operands[0].type==capstone.x86.X86_OP_IMM:
                return ins.operands[0].imm
            require('rip' in ins.op_str,'external operand')
            return ins.address+ins.size+ins.disp
        raise ValueError('disjoint call not at instruction boundary')

    def only(values):
        value,=values
        return value

    # The same two field names occur in the separate JSON serializer.
    letters={(LOOKUP,0x7c):external(0x5b57620,0x34), (LOOKUP,0xb9):external(0x5b57620,0x5d)}
    siblings={0x32:0x33,0x61:0x65,0x89:0x8b,0xc6:0xfa,0x9d:0x1b5,0xda:0x1fa}
    encoders={(LOOKUP,k):external(0x4d6d890,v) for k,v in siblings.items()}

    line=helpers(node)
    block=only(line[355])
    paths={
        (HEIGHT,0x369):('11JournalHashuRy',only(line[819])),
        (PLACE,0x347):('5Place',only(line[712])),
        (FORWARD,0x5a):('14write_borrowed',only([a for a in line[578] if external(a,161)==block])),
    }
    rolling={k: (tag,only([a for a in line[477] if external(a,316)==p])) for k,(tag,p) in paths.items()}
    require(rolling[FORWARD,0x5a][1]==external(0x51fc3e0,0x1bb),'independent daily user')

    # The route width fixes the tree destructor. The RPC writer is the
    # destructor reached in a disjoint owner. Neither rule orders the twins.
    writer=external(0x5b0de90,0x30)
    tree={4:external(0x57c5cf0,0x40d),8:external(0x57c58d0,0x40d)}
    require(tree[4]!=tree[8] and tree[8]==external(0x57c6110,0x40d),'tree widths')
    other=external(0x51cf360,0x1384)
    ro=node.target.secs['.rodata']
    data=node.data[ro['offset']:ro['offset']+ro['size']]

    def refine(a,r,possible):
        key=(a,r['offset'])
        comp=r['compiled']
        if key in letters:
            want=bytes.fromhex(comp['data'])
            idx=letters[key]-ro['address']
            require(data[idx:idx+len(want)]==want,'JSON field name')
            return 'external-name',[letters[key]]
        if key in encoders:
            v=encoders[key]
            require(v in possible,'disjoint MessagePack user')
            return 'external-encoder',[v]
        if key in rolling:
            tag,v=rolling[key]
            require(tag in comp['function'] and v in possible,'rolling type or content')
            return 'typed-line',[v]
        if a==GROUP and r['offset'] in (0x10b,0x118,0x127,0x134):
            n=4 if '4_usize' in comp['function'] else 8
            require(f'{n}_usize' in comp['function'],'route type')
            choices=[v for v in possible if external(v,0x3b)==writer and external(v,0x6f)==writer
                     and external(v,0x54)==tree[n] and external(v,0x86)==tree[n]]
            require(len(choices)==n//4,'route candidates')
            return 'release-pair',choices
        if key==(GROUP,0x59):
            # These two equal literals need not correspond bijectively to
            # the two callers. Record that exclusion as a hypothesis only.
            require(len(possible)==2 and other in possible,'directory copies')
            return 'duplicate-path',possible
        if a in DEBUG and r['offset']==0x11:
            # The two complete arrays of string lengths precede the tables.
            # Each candidate is still ambiguous even after checking all names.
            texts=[bytes.fromhex(h) for h in comp['texts']]
            expected=b''.join(struct.pack('<Q',len(t)) for t in texts)
            at=data.find(expected)
            choices=[]
            while at>=0:
                b=at+len(expected)
                offsets=struct.unpack_from('<29i',data,b)
                if all(data[b+off:b+off+len(t)]==t for t,off in zip(texts,offsets,strict=True)):
                    choices.append(ro['address']+b)
                at=data.find(expected,at+1)
            require(len(choices)==2,'two complete Debug arrays')
            return 'text-pairs',choices
        return 'compiler',possible

    return refine
