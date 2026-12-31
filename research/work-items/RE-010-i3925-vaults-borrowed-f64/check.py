"""RE-010 #3925. Borrowed Vault key writers with a conditional tail call."""
import argparse
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-010-i3925-vaults-records'))
from check import extents, frame, reg, v

PACKET = str(HERE.relative_to(v.ROOT))
FIELDS = [(0x44a68ea, b'leader_commission', b'is_closed', 0x44f9110),
          (0x44a692d, b'lockup_duration', b'allow_deposits', 0x44faec0)]


def build(out, size):
    root = out/'x86_64-unknown-linux-gnu/release'
    funcs = {}
    for path in sorted((root/'deps').glob(v.BIN_NAME+'-*.rcgu.o')):
        obj = path.read_bytes()
        if not path.name.endswith('.rcgu.o.rcgu.o') and obj.startswith(b'\x7fELF'):
            for s,b,r in v.object_relocated_functions(obj):
                funcs[s] = b,r
    parent, = [r for s,(b,r) in funcs.items() if v.SYMBOL_PART in s and len(b) == 816]
    results = {}
    exe = root/v.BIN_NAME
    linked = exe.read_bytes()
    fdes = extents(linked)
    with exe.open('rb') as stream:
        tab = ELFFile(stream).get_section_by_name('.symtab')
        for site,key,_,_ in FIELDS:
            symbol, = [s['symbol'].removeprefix('.text.') for s in parent
                       if s['offset'] == site+1-0x44a66f0 and s['kind'] == 4]
            body, slots = funcs[symbol]
            assert len(body) == size and key.hex() in [r['rodata_bytes'] for r in slots]
            sym, = tab.get_symbol_by_name(symbol)
            va = sym['st_value']
            row = fdes[va]
            assert row['end']-va == size and row['lsda'] is None
            assert v.bp.compare(body,v.va_bytes(linked,va,size),slots)['relocation_qualified']
            helpers = {s['symbol']: funcs[s['symbol'].removeprefix('.text.')] for s in slots if s['kind']==4}
            results[key] = symbol,body,slots,helpers,row,frame(linked,row,'cie'),frame(linked,row,'fde')
    return results


def stable(doc):
    # Cargo uses absolute path dependencies in crate hashes. Across checkouts
    # retain roles and bytes, comparing the already placed FDE, not its address.
    for r in doc['records']:
        for item in [r, *r['object_slots']]:
            item['symbol'] = re.sub('[a-f0-9]{16,32}', '<crate-hash>', item['symbol'])
        r.pop('source_frame')
        r.pop('original_fde')
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', nargs=3, type=Path, help='two outlined builds and the inline control')
    ap.add_argument('--write',action='store_true')
    ap.add_argument('--register',action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fdes = extents(data)
    builds = build(args.dirs[0],99)
    assert len(set(d.resolve() for d in args.dirs)) == 3 and builds == build(args.dirs[1],99)
    baseline = build(args.dirs[2],126)
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True

    def decode(a):
        ins = list(cs.disasm(v.va_bytes(data,a,fdes[a]['end']-a),a))
        assert ins[-1].address+ins[-1].size == fdes[a]['end']
        return ins

    calls = [(i.address,i.operands[0].imm) for i in decode(0x44a7470)
             if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]
    def by_size(n):
        dst, = {d for _,d in calls if fdes[d]['end']-d == n}
        return dst

    fp, string = by_size(486),by_size(1270)
    print(v.TARGET_SHA256, 'two builds', hex(fp), hex(string))
    records, bodies, wins = [], b'', []
    for site,key,next_key,a in FIELDS:
        s,b,rs,helpers,frame_row,cie,fde = builds[key]
        assert fdes[a]['end'] == a+99 and fdes[a]['lsda'] is None
        assert v.masked_hits(data,b,rs) == [a]
        assert v.va_bytes(data,site,5) == b'\xe8'+struct.pack('<i',a-site-5)
        ref, = [(i.address,i.address+i.size+i.disp) for i in decode(0x44a66f0)
                if i.mnemonic == 'lea' and 'rip' in i.op_str
                and v.va_bytes(data,i.address+i.size+i.disp,len(next_key)) == next_key]
        literal = ref[1]-len(key)
        assert v.va_bytes(data,literal,len(key)) == key
        assert [(r['offset'],r['kind']) for r in rs] == [(6,4),(17,2),(44,4),(73,4)]
        assert rs[0]['symbol'] == rs[3]['symbol'] and 'serialize_f64' in rs[0]['symbol']
        assert 'write_str' in rs[2]['symbol']
        dests = [fp,literal,string,fp]
        placed = bytearray(b)
        for r,d in zip(rs,dests):
            pos = r['offset']
            assert r['addend'] == -4 and r['width'] == 4 and b[pos:pos+4] == bytes(4)
            struct.pack_into('<i',placed,pos,d-a-pos-4)
        code = bytes(placed)
        assert v.masked_hits(data,code,[]) == [a]
        target = v.va_bytes(data,a,99)
        assert code == target
        for r,d in zip(rs,dests):
            wrong = bytearray(code)
            pos = r['offset']
            struct.pack_into('<i',wrong,pos,d+1-a-pos-4)
            assert wrong != target
        before, actual, count, neg = v.check(data,a,b,rs)
        assert actual == dests and count == 1
        assert neg == dict(bit_flip_sites=83,bit_flips_rejected=83,reloc_shifts_rejected=4,truncation_rejected=1)
        native = fdes[a]
        assert cie == frame(data,native,'cie')
        moved = bytearray(fde)
        struct.pack_into('<Ii',moved,4,native['fde']+4-native['cie'],a-native['fde']-8)
        assert moved == frame(data,native,'fde')
        calls_out = {}
        for r,d in zip(rs,dests):
            if r['kind'] != 4:
                continue
            h,j = helpers[r['symbol']]
            t = v.va_bytes(data,d,fdes[d]['end']-d)
            calls_out[hex(d)] = dict(size=len(h),target_size=len(t),object_sha256=v.sha(h),target_sha256=v.sha(t),
                                     comparison=v.bp.compare(h,t,j) if len(h)==len(t) else None)
        print(hex(site),key.decode(),hex(a),'control',len(baseline[key][1]),'before',before['raw_equal_bytes'],
              'after',len(code),'CIE/FDE',len(cie),len(fde),neg,v.sha(code))
        print([(k,h['size'],h['target_size']) for k,h in calls_out.items()])
        record = dict(id=f'node115-i3925-vaults-borrowed-{a:x}',start=a,end=a+99,size=99,start_va=hex(a),
                      symbol=s,body_offset=len(bodies),body_sha256=v.sha(code),target_body_sha256=v.sha(target),
                      site=site,ref=ref,object_hex=b.hex(),object_slots=rs,destinations=dests,relocations=[],
                      control_sha256=v.sha(baseline[key][1]),before=before,after=v.bp.compare(code,target,[]),
                      controls=neg,callees=calls_out,source_frame=frame_row,target_frame=native,cie=cie.hex(),
                      original_fde=fde.hex(),placed_fde=moved.hex())
        reg.PACKET = PACKET
        w = reg.window(record,len(records))
        w['label'] = f'Vault borrowed {key.decode()} field with serialize_f64 tail at {hex(a)}'
        w['boundary_basis'] = 'Complete #115 .text FDE and unique raw hit after sibling placement, linked CIE and adjusted FDE equal'
        del w['relocations']
        wins.append(w)
        records.append(record)
        bodies += code
    doc = dict(target_sha256=v.TARGET_SHA256,record_calls=calls,records=records)
    files = {'records.json':(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode(),'bodies.bin':bodies}
    for name,content in files.items():
        if args.write:
            (HERE/name).write_bytes(content)
        saved = (HERE/name).read_bytes()
        if name == 'records.json':
            assert stable(json.loads(saved)) == stable(json.loads(content))
        else:
            assert saved == content
    if args.register:
        for old in reg.vreg.load()['windows']:
            for w in wins:
                if old['target']=='node115' and old['id']!=w['id']:
                    assert old['end']<=w['start'] or old['start']>=w['end'], old['id']
        reg.vreg.upsert_windows(wins,evidence={PACKET+'/'+k:v.sha(b) for k,b in files.items()})


if __name__ == '__main__':
    main()
