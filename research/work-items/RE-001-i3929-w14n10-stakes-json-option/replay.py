#!/usr/bin/env python3
"""Read-only static replay. Never executes the captured target or a harness."""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NEW = {0x4d52510: 368, 0x5110840: 580}
CONTEXT = {0x595f490: 441}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.data = data
        self.sections = sections(data)
        self.byname = {s['name']: s for s in self.sections}
        self.fdes = eh_frame_records(data)[1]
        self.by_start = {}
        for f in self.fdes:
            self.by_start.setdefault(f['start'], []).append(f)
        self.overrides = {}
        self.slots = {}
        ds = self.read_section('.dynsym')
        strings = self.read_section('.dynstr')
        for name in ('.rela.dyn', '.rela.plt'):
            if name not in self.byname:
                continue
            for va, info, addend in struct.iter_unpack('<QQq', self.read_section(name)):
                idx = info >> 32
                off = struct.unpack_from('<I', ds, idx * 24)[0] if idx else 0
                symbol = strings[off:strings.index(0, off)].decode() if idx else None
                self.slots[va] = dict(type=info & 0xffffffff, symbol=symbol, addend=addend)

    def read_section(self, name):
        s = self.byname[name]
        return self.data[s['offset']:s['offset'] + s['size']]

    def section(self, va, n=1):
        found = [s for s in self.sections if s['type'] != 8 and s['address']
                 and s['address'] <= va and va + n <= s['address'] + s['size']]
        require(len(found) == 1, 'unique file-backed section')
        return found[0]

    def read(self, va, n):
        s = self.section(va, n)
        off = s['offset'] + va - s['address']
        out = bytearray(self.data[off:off+n])
        for address, value in self.overrides.items():
            if va <= address < va+n:
                out[address-va] = value
        return bytes(out)

    def fde(self, va, n):
        fs = self.by_start.get(va, [])
        require(len(fs) == 1 and fs[0]['end'] == va+n, 'unique exact FDE extent')
        require(self.section(va, n)['flags'] & 4, 'executable section')
        return fs[0]


def instructions(im, start, n):
    rows = list(MD.disasm(im.read(start, n), start))
    require(rows and rows[0].address == start and
            sum(i.size for i in rows) == n, 'complete instruction decode')
    boundaries = {i.address for i in rows}
    for i in rows:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
            dest = i.operands[0].imm
            require(start <= dest < start+n and dest in boundaries, 'internal branch boundary')
    return rows


def function(im, start, n):
    fde = im.fde(start, n)
    rows = instructions(im, start, n)
    refs = []
    for i in rows:
        if i.group(cs.CS_GRP_CALL) and i.operands[0].type == cs.x86.X86_OP_IMM:
            dest = i.operands[0].imm
            entry = dict(site=i.address, kind='direct-call', destination=dest)
            sec = im.section(dest)
            entry['section'] = sec['name']
            if sec['name'] == '.text':
                fs = im.by_start.get(dest, [])
                require(len(fs) == 1, 'direct callee FDE')
                entry['end'] = fs[0]['end']
                entry['sha256'] = sha(im.read(dest, fs[0]['end']-dest))
            else:
                require(sec['name'] in ('.plt', '.plt.sec'), 'external call PLT')
                entry['bytes16'] = im.read(dest, 16).hex()
            refs.append(entry)
        for op in i.operands:
            if op.type != cs.x86.X86_OP_MEM or op.mem.base != cs.x86.X86_REG_RIP:
                continue
            dest = i.address+i.size+op.mem.disp
            entry = dict(site=i.address, kind='rip-memory', destination=dest,
                         section=im.section(dest)['name'])
            if dest in im.slots:
                entry['relocation'] = im.slots[dest]
                entry['bytes'] = im.read(dest, 8).hex()
                if im.slots[dest]['type'] == 8:
                    resolved = im.slots[dest]['addend']
                    require(resolved in im.by_start, 'GOT callee FDE')
                    entry['resolved_start'] = resolved
            else:
                # All non-GOT references in the three selected bodies are literal data.
                require(entry['section'] == '.rodata', 'literal section')
                entry['bytes32'] = im.read(dest, 32).hex()
            refs.append(entry)
    return dict(start=start, end=start+n, file_offset=im.section(start,n)['offset']+
                start-im.section(start,n)['address'], fde=fde,
                sha256=sha(im.read(start,n)), bytes_hex=im.read(start,n).hex(),
                instructions=[dict(va=i.address, bytes=i.bytes.hex(), mnemonic=i.mnemonic,
                                   operands=i.op_str) for i in rows], references=refs)


def semantic_checks(im):
    # Exact instruction anchors cover niche polarity, output tag, lengths,
    # field offsets, both helper calls and success/error routing.
    anchors = {
        0x4d5251f: '49bf0100000000000080', # absent input niche
        0x4d52529: '4c393e750549ffcfeb2f', # absent -> null tag, bypass map
        0x4d5253b: 'be01000000ba02000000', # Some(2) map length
        0x4d5255a: '488943084983c704', # error payload, niche+4 -> error tag
        0x4d525bb: 'ba120000004c89f1e828fb3b00', # first key len18/input+0
        0x4d525c8: '4885c07520', # first error skips second field
        0x4d525cd: '4983c620', # second field at input+32
        0x4d525db: 'ba0f0000004c89f1e858d13b00', # key len15
        0x4d525e8: '4885c07423', # success -> end
        0x5110861: '31c0483b070f808c010000', # sentinel map mode -> raw branch
        0x51108fd: 'e80e1cc4ff', # optional stakes serializer
        0x5110902: '4883c50548396c24687529', # error tag -> free key; others insert
        0x5110993: 'e8a805deff', # map insertion
        0x51109ef: 'e85cfdfdff', # overwritten Value drop
        0x51109f8: '4883fb1e752e', # raw token length 30
        0x5110a26: '48ffc549392f', # value niche compare; flags not consumed
        0x5110a2c: '48c74424180a000000', # all raw paths make error code10
        0x595f527: '498d4e20', # caller's stakes at +32
        0x595f535: 'ba06000000e801137bff', # stakes key length6 + call
    }
    for va, wanted in anchors.items():
        require(im.read(va,len(bytes.fromhex(wanted))).hex()==wanted,
                'semantic instruction anchor '+hex(va))
    for va, wanted in [(0x917330,b'validator_to_stake'), (0x917342,b'hard_validators'),
                       (0x9383ef,b'stakes'), (0x938416,b'jailed_validators')]:
        # First field includes 18 bytes: validator_to_stake is 18 bytes.
        require(im.read(va,len(wanted)) == wanted, 'literal '+hex(va))
    require(im.read(0x4536b0,16)+im.read(0x455fd0+2,14) ==
            b'$serde_json::private::RawValue', 'overlapping raw token vectors')
    require(im.slots[0x64e6440]['addend']==0x5c558a0 and
            im.slots[0x64e6448]['addend']==0x5c55a00, 'map start/end destinations')
    return anchors


def registry():
    top=json.loads((ROOT/'research/byte-windows.json').read_text())
    require(top['targets']['node115']['sha256']==SHA, 'registry target identity')
    rows=list(top['windows'])
    for path in top['shards']:
        doc=json.loads((ROOT/path).read_text())
        rows.extend(doc['windows'] if isinstance(doc,dict) else doc)
    return rows


def ownership(rows):
    for start,n in NEW.items():
        hits=[r['id'] for r in rows if r['target']=='node115' and
              r['start']<start+n and r['end']>start]
        require(not hits, 'new range overlaps current ownership: '+str(hits))
    hits=[r for r in rows if r['target']=='node115' and r['start']<0x595f649
          and r['end']>0x595f490]
    require(len(hits)==1 and hits[0]['start']==0x595f490 and
            hits[0]['end']==0x595f649 and hits[0]['component']=='consensus',
            'one current consensus caller owner')
    return {k:hits[0][k] for k in ('id','target','start','end','component','target_body_sha256','evidence')}


def xrefs(im):
    """E8 scan is only a candidate search; decode each hit from its enclosing FDE."""
    text=im.read_section('.text'); base=im.byname['.text']['address']
    starts=sorted(im.by_start)
    out=[]; off=text.find(b'\xe8')
    while off>=0 and off+5<=len(text):
        dest=base+off+5+struct.unpack_from('<i',text,off+1)[0]
        if dest in NEW:
            va=base+off; index=bisect.bisect_right(starts,va)-1
            require(index>=0,'xref enclosing FDE')
            a=starts[index]; fs=im.by_start[a]
            require(len(fs)==1 and va<fs[0]['end'],'xref FDE unique')
            ins=instructions(im,a,fs[0]['end']-a)
            require(any(i.address==va and i.mnemonic=='call' and
                        i.operands[0].type==cs.x86.X86_OP_IMM and
                        i.operands[0].imm==dest for i in ins),'xref instruction boundary')
            out.append(dict(site=va,caller_start=a,destination=dest))
        off=text.find(b'\xe8',off+1)
    require(out==[dict(site=0x51108fd,caller_start=0x5110840,destination=0x4d52510),
                  dict(site=0x595f53a,caller_start=0x595f490,destination=0x5110840)],
            'focused direct-call xrefs')
    return out


def capture(im):
    require(sha(im.data)==SHA,'exact node identity')
    semantic_checks(im)
    owner=ownership(registry())
    require(sha(im.read(owner['start'],owner['end']-owner['start']))==
            owner['target_body_sha256'],'current caller owner bytes')
    return dict(target_sha256=SHA,new_static_bytes=sum(NEW.values()),
                implementation_bytes_claimed=0,
                functions=[function(im,a,n) for a,n in NEW.items()],
                context=function(im,0x595f490,441),caller_owner=owner,direct_xrefs=xrefs(im))


def rejects(fn, label):
    try:
        fn()
    except (ValueError, AssertionError):
        return
    raise ValueError('control accepted: '+label)


def main():
    manifest={}
    for line in (HERE/'MANIFEST.sha256').read_text().splitlines():
        digest,name=line.split(None,1); name=name.lstrip('*')
        require(name not in manifest,'duplicate manifest entry')
        manifest[name]=digest
        require(sha((HERE/name).read_bytes())==digest,'manifest '+name)
    require(set(manifest)=={str(p.relative_to(HERE)) for p in HERE.rglob('*')
                            if p.is_file() and p.name!='MANIFEST.sha256'},'complete manifest')
    im=Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
    expected=json.loads((HERE/'findings.json').read_text())
    actual=capture(im)
    require(actual==expected,'fresh target findings equal packet')
    body_controls=0
    for r in expected['functions']:
        body=bytes.fromhex(r['bytes_hex'])
        for offset in range(len(body)):
            altered=bytearray(body); altered[offset]^=1
            rejects(lambda: require(sha(altered)==r['sha256'],'body identity'), 'body byte')
            body_controls+=1
        rejects(lambda: im.fde(r['start']+1,len(body)-1),'shifted FDE')
        rejects(lambda: im.fde(r['start'],len(body)-1),'truncated FDE')
    semantic_controls=0
    for va,wanted in semantic_checks(im).items():
        im.overrides[va]=im.read(va,1)[0]^1
        rejects(lambda: semantic_checks(im),'semantic opcode')
        im.overrides.clear(); semantic_controls+=1
    for va in (0x917330,0x917342,0x9383ef,0x938416,0x4536b0,0x455fd2):
        im.overrides[va]=im.read(va,1)[0]^1
        rejects(lambda: semantic_checks(im),'literal')
        im.overrides.clear(); semantic_controls+=1
    saved=im.slots[0x64e6440]['addend']; im.slots[0x64e6440]['addend']=saved+1
    rejects(lambda: semantic_checks(im),'GOT destination'); im.slots[0x64e6440]['addend']=saved
    rows=registry()
    rejects(lambda: ownership(rows+[dict(id='negative-overlap',target='node115',
        start=0x5110841,end=0x5110842)]),'interior overlap')
    rejects(lambda: require(sha(im.data[:-1])==SHA,'target hash'),'truncated target')
    print('PASS: 2 unregistered FDEs, 948 statically recovered bytes; 0 implementation bytes claimed', flush=True)
    print('PASS: current caller ownership/bytes, direct xrefs, full decode, branches, literals and GOT destinations', flush=True)
    print(f'PASS: {body_controls} body-byte flips, {semantic_controls} semantic/literal flips, GOT, extent, overlap and target controls', flush=True)


if __name__=='__main__':
    main()
