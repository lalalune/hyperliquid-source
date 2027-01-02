"""Static placement for the delayed action Vec broadcaster and Evm payload."""
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parents[1]
a = runpy.run_path(str(here/'borrowed-children-finish/replay.py'))['a']
reserve = 0x231e050
digits = 0x455d40
cache, init = 0x64dfa60, 0x64dfa68
slots = {r['r_offset']:(r['r_info'],r['r_addend'])
         for r in a.elf.get_section_by_name('.rela.dyn').iter_relocations()
         if r['r_offset'] in (cache,init)}
if not (slots=={cache:(8,0x6500098),init:(8,0x5cadd50)}):
    raise AssertionError()
print('RELATIVE',slots)
for addr,data in [(digits,b'0123456789abcdef'),(0x4503b0,bytes([15])*16),(0x5ed201,b'Address')]:
    if not (a.image[addr:addr+len(data)]==data):
        raise AssertionError()
    print(hex(addr),data.hex())
for va in (0x5cadd50,0x25e8bf0,reserve,0x226e3e0):
    a.body(va)
row = {i.address:i for i in a.body(0x2755c50,1228)}
a.trace(i for k,i in row.items() if 0x2755f63<=k<=0x2755f78)
a.call(row.values(),0x2755f73,0x282de90)
if not (row[0x2755f63].op_str=='r14, 0x125' and row[0x2755f70].op_str=='rdx, r14'):
    raise AssertionError()
ix = {}
for folder,meta,code,original,va,plan in [
    ('RE-001-node115-state-reply-fields','census','bodies',0x4e0db30,0x282de90,
     [0x22ebeb0,reserve,reserve]),
    ('RE-001-node115-delayed-broadcaster','records','objects',0x5482ec0,0x22ebeb0,
     [0x5ed201,0x226e3e0,0x298bad0]+[reserve]*6),
    ('RE-011-evm-fixed-rmp-3d40650','census','bodies',0x298bad0,0x298bad0,
     [cache,digits,init,0x2a31790,0x25e8bf0]+[reserve]*3),
    ('RE-001-node115-wave20-unattributed-a-census','windows','bodies',0x2a31790,0x2a31790,
     [0x4503b0,digits,digits,digits])]:
    d = here.parent/folder
    doc = (d/(meta+'.json')).read_bytes()
    blob = (d/(code+'.bin')).read_bytes()
    print(folder,a.sha(doc),a.sha(blob))
    r, = [x for x in a.json.loads(doc)['records'] if x['start']==original]
    n = r['end']-original
    off = r['source_offset']
    raw = blob[off:off+n]
    if not (len(raw)==n and a.sha(raw)==r['source_body_sha256']):
        raise AssertionError()
    print(hex(original),off,r.get('symbol',r.get('source_symbol')),a.sha(raw),raw.hex())
    body = a.body(va,n)
    a.trace(body)
    ix.update({i.address:i for i in body})
    target = a.image[va-4096:va-4096+n]
    placed = bytearray(raw)
    for rel,dest in zip(r['relocations'],plan,strict=True):
        k = rel['offset']
        kind = 9 if dest in (cache,init) else 2 if dest<0x1000000 else 4
        if not ((rel['kind'],rel['width'],rel['addend'])==(kind,4,-4)):
            raise AssertionError()
        if not (raw[k:k+4]==bytes(4)):
            raise AssertionError()
        op, = [i for i in body if i.address+i.size==va+k+4]
        if not (op.address+(op.imm_offset if kind==4 else op.disp_offset)==va+k):
            raise AssertionError()
        if not (op.mnemonic in (('call','jmp') if kind==4 else ('mov','call') if kind==9 else ('lea','movdqa'))):
            raise AssertionError()
        print('bind',k,kind,hex(dest),rel.get('object_symbol',rel.get('symbol','unnamed')))
        struct.pack_into('<i',placed,k,dest-va-k-4)
    if not (placed==target):
        raise AssertionError()
    for j in range(n):
        bad = placed.copy()
        bad[j] ^= 1
        if not (bad!=target):
            raise AssertionError()
    for rel,dest in zip(r['relocations'],plan,strict=True):
        bad = placed.copy()
        k = rel['offset']
        struct.pack_into('<i',bad,k,dest+16-va-k-4)
        if not (bad!=target):
            raise AssertionError()
    print('result',hex(va),'raw',sum(x==y for x,y in zip(raw,target)),
          'placed',n,'rejected',n+len(plan))
if not (ix[0x282dec3].bytes[-8:]+ix[0x282ded1].bytes[-3:]==b'broadcaster'):
    raise AssertionError()
if not (ix[0x282dee2].op_str=='rsi, rdx' and ix[0x282deed].op_str=='0x22ebeb0'):
    raise AssertionError()
if not (ix[0x22ebeb8].op_str=='r14, [rsi + 1]'):
    raise AssertionError()
if not (ix[0x22ebebc].op_str=='byte ptr [rsi], 1'):
    raise AssertionError()
if not (ix[0x22ebebf].op_str=='0x22ebf46'):
    raise AssertionError()
if not (ix[0x22ebf09].bytes[-8:]+ix[0x22ebf17].bytes[-3:]==b'Broadcaster'):
    raise AssertionError()
if not (ix[0x22ebf8f].bytes[-2:]+ix[0x22ebf8a].bytes[-1:]==b'Evm'):
    raise AssertionError()
if not (ix[0x22ebf3c].op_str=='r8, r14' and ix[0x22ebfa0].op_str=='rsi, r14'):
    raise AssertionError()
a.call(ix.values(),0x22ebf3f,0x226e3e0)
a.call(ix.values(),0x22ebfa3,0x298bad0)
if not (ix[0x298baeb].op_str=='byte ptr [rdx + 0x1a], 0'):
    raise AssertionError()
if not (ix[0x298baef].op_str=='0x298bb8a'):
    raise AssertionError()
if not (bytes(ix[k].bytes[-1] for k in (0x298bb9e,0x298bbb2))==b'\xc4\x20'):
    raise AssertionError()
if not ([ix[k].disp for k in (0x298bbca,0x298bbcd)]==[0,16]):
    raise AssertionError()
if not (ix[0x298bb0c].bytes[-2:]==b'0x'):
    raise AssertionError()
if not (ix[0x298bc03].op_str=='esi, 0x20' and ix[0x298bc12].op_str=='edx, 0x42'):
    raise AssertionError()
if not (ix[0x298bb26].op_str=='eax, 0x200'):
    raise AssertionError()
if not (ix[0x298bb7b].op_str=='rax, 2' and ix[0x298bb7f].op_str=='rax, 0x21'):
    raise AssertionError()
if not (ix[0x298bb83].op_str=='0x298bb40'):
    raise AssertionError()
# Check binary growth boundaries using the three decoded comparisons.
if not ([ix[k].mnemonic for k in (0x298bb94,0x298bbac,0x298bbc4)]==['je','je','jbe']):
    raise AssertionError()
for space,want in [(0,0x298bc43),(1,0x298bc70),(2,0x298bca1),(33,0x298bca1),(34,0x298bbca)]:
    pc = (ix[0x298bb94].operands[0].imm if space==0 else
          ix[0x298bbac].operands[0].imm if space==1 else
          ix[0x298bbc4].operands[0].imm if space-2<=ix[0x298bbc0].operands[1].imm
          else ix[0x298bbc4].address+ix[0x298bbc4].size)
    if not (pc==want):
        raise AssertionError()
    print('spare',space,'first reserve block or copy',hex(pc))
