"""RE-009 #3910. Cross-check other writers, readers and Rust layout against node #115."""
import json
from pathlib import Path
import struct
import sys

from capture import HERE, KEYS, digest, encode, need
from image import View, OMIT, TARGET, cs, dest, rip
import pvs
import reader
import writer


TYPES = ['bool']*4+['usize','usize','bool','ScaledVlm(u64)','UsdcNtli(i64)','Reserves',
                    'f64','f64','BackstopLiquidator','BucketGuard','BucketLimits','BucketLimits',
                    'BucketCounter','BucketLimits','BucketLimits','bool','UsdcNtl(u64)','map carrier']
SIBLINGS = dict(zip(('bool','usize','f64','BucketGuard','UsdcNtl(u64)'),
                    ('spot_disabled','prune_agent_idx','max_order_distance_from_anchor',
                     'funding_distribute_guard','pvs.mptc,ptc')))


def inputs():
    for row in (HERE/'INPUTS.sha256').read_text().splitlines():
        sha,path = row.split('  ')
        need(digest(Path(path).read_bytes())==sha,'input '+path)


def match(rows,object_layout):
    need(list(rows)==KEYS,'key order')
    need(object_layout[:2]==[336,8],'size/alignment')
    actual = [int(z['offset'],16) for z in rows.values()]
    need(actual==object_layout[2:],'displacement disagreement')


def projection(data,rows):
    arrays = data['arrays']
    result = {}
    for model in ('TYPED','PLAIN','RAW_TIME','TAGGED','SAME','BYTES'):
        values = arrays[model]
        need(len(values)==len(KEYS)+2,'length')
        wrong = [k for k,off in zip(KEYS,values[2:]) if int(rows[k]['offset'],16)!=off]
        result[model] = dict(size=values[0],align=values[1],equal_offsets=len(rows)-len(wrong),
                             disagreement=wrong)
        if model in ('TYPED','SAME','BYTES'):
            match(rows,values)
        else:
            need(wrong,'alternate layout must differ')
    nested = dict(GUARD=[16,8,8,0],LIMIT=[16,8,8,0],RESERVES=[48,8,40,32,0],
                  COUNTER=[24,8,0,8],BACKSTOP=[88,8,0,16])
    for k,s in nested.items():
        need(arrays[k]==s,'nested '+k)
    return result


def cross(v,rows,layout):
    match(rows,layout)
    writer.classes(v)
    writer.nested(v)
    names = reader.diagnostics(v)
    reader.names(v)
    dec = reader.readers(v)
    r = dec['roots'][hex(reader.ROOT)]['fields']
    success = reader.success(v,r,{k:int(z['offset'],16) for k,z in rows.items()})
    pvs.pvs_reader(v)
    pvs.pvs_writer(v)
    anchor = pvs.anchor(v)
    scalar = pvs.siblings(v)
    need(OMIT not in v.program and OMIT not in v.fns,'excluded')
    info = dict(target_sha256=TARGET,omitted_fde=hex(OMIT),writer=rows,
                reader=dec,packed=success,expecting=names,pvs=anchor,
                exchange_controls=scalar,**v.evidence())
    fields = ['key\toffset\tmodel\tload_pc\twriter_call\twriter\treader_call\treader_or_got\tother_user']
    for k,kind in zip(KEYS,TYPES):
        row = rows[k]
        fields.append('\t'.join([k,row['offset'],kind,row['source'],row['call'],row['writer'],
                                 r[k]['call'],r[k]['decoder'],SIBLINGS.get(kind,'-')]))
    return info, ('\n'.join(fields)+'\n').encode()


def negatives(v,info,layout):
    # Only cached Capstone instructions or RELATIVE entries in the transient
    # object change. The authenticated file and the FDE body cache stay intact.
    records = []

    def reject(label,fn):
        try:
            fn()
        except ValueError as x:
            records.append(dict(test=label,reason=str(x)))
        else:
            raise ValueError('accepted '+label)

    def change(p,pc,at,value,label,fn):
        original = v.at(p,pc)
        raw = bytearray(original.bytes)
        raw[at:at+len(value)] = value
        modified, = v.decoder.disasm(bytes(raw),pc)
        need(original.size==modified.size and original.bytes!=modified.bytes,'mutation size or no-op')
        v.program[p][pc] = modified
        try:
            reject(label,fn)
        finally:
            v.program[p][pc] = original

    def retarget(p,pc,to,label,fn):
        ins = v.at(p,pc)
        slot = ins.disp_offset if rip(ins) else ins.imm_offset
        need(bool(slot),'PC-relative operand')
        change(p,pc,slot,struct.pack('<i',to-pc-ins.size),label,fn)

    def checked_fields():
        match(writer.fields(v),layout)

    fields = info['writer']
    for key,row in fields.items():
        pc = int(row['source'],16)
        ins = v.at(writer.ROOT,pc)
        if key=='b':
            at = ins.modrm_offset
        elif key=='u':
            at = ins.imm_offset
        else:
            at = ins.disp_offset
        need(0<at<ins.size,'source operand')
        change(writer.ROOT,pc,at,bytes([ins.bytes[at]^1]),'change source '+key,checked_fields)
        loc = int(row['name'],16)
        root = int(info['reads'][row['name']]['root'],16)
        retarget(root,loc,0x94518f if key!='u' else 0x945180,'change key '+key,checked_fields)

    classes = list(info['expecting'].items())
    for j,(name,record) in enumerate(classes):
        addr = int(record[4],16)+24
        old = v.elf.slots[addr]
        v.elf.slots[addr] = classes[(j+1)%len(classes)][1][6]
        try:
            reject('swap expecting '+name,lambda: reader.diagnostics(v))
        finally:
            v.elf.slots[addr] = old

    arms = info['reader']['roots'][hex(reader.ROOT)]['fields']
    for key,slot in [('pmmt',0x64e2580),('pmmu',0x64e2580),('p',0x64e2580),('n',0x64dfeb0),
                     ('mbs',0x2f76320),('pma',0x2f59a60),('bog',0x3294480),('e',0x46f3cb0)]:
        retarget(reader.ROOT,int(arms[key]['call'],16),slot,'wrong decoder '+key,
                 lambda: reader.arms(v,reader.ROOT))
    for pc in (0x31a14b7,0x31a1a42,0x31a1ac0,0x31a1af1):
        retarget(0x31a1270,pc,0x2f76320,'signed pvs '+hex(pc),lambda: pvs.pvs_reader(v))
    retarget(0x35c31a0,0x35c31ac,0x64828c8,'ordinary u64 for pvs',lambda: pvs.anchor(v))
    retarget(0x2b7f5b0,0x2b7f846,0x644b500,'same methods but wrong usize table',lambda:pvs.siblings(v))
    retarget(0x46f4560,0x46f45bf,0x64df5d0,'reverse guard dispatch',lambda: pvs.siblings(v))
    retarget(0x2fd7260,0x2fd832b,0x3294480,'BucketLimits for external BucketGuard',lambda: pvs.siblings(v))
    retarget(0x2fd7260,0x2fda41b,0x64e2580,'u64 for external bool',lambda: pvs.siblings(v))
    for p,pc,tag in [(0x4e380c0,0x4e380e9,0xcf),(0x57d08e0,0x57d090b,0xcb),
                     (0x4e386d0,0x4e38914,0xcf),(0x56783a0,0x56783ea,0xc0)]:
        change(p,pc,v.at(p,pc).imm_offset,bytes([tag]),'wrong wire tag '+hex(pc),
               lambda: writer.classes(v))
    reject('subject address access',lambda:v.instructions(OMIT))
    return records


def main():
    inputs()
    compiled = json.loads((HERE/'layout.json').read_text())
    typed = compiled['arrays']['TYPED']
    v = View()
    rows = writer.fields(v)
    info,table = cross(v,rows,typed)
    cases = projection(compiled,rows)
    failures = negatives(v,info,typed)
    again = cross(v,writer.fields(v),typed)
    need(again==(info,table),'non-restored observation')
    outputs = {'types.tsv':table,'proof.json':encode(info),
               'controls.json':encode(dict(layout=cases,rejected=failures))}
    mode = sys.argv[1:]
    need(mode in ([],['--record']),'usage: verify.py [--record]')
    print('Linux x86-64 #115',TARGET)
    print('Capstone',cs.__version__,'excluded body',hex(OMIT))
    print('Rust projection',digest((HERE/'layout.json').read_bytes()))
    print('writer and named reader fields',len(rows),'named and positional success stores',
          [len(x) for x in info['packed'].values()])
    print('authenticated FDEs',len(info['fns']),'edges',len(info['calls']),
          'strings',len(info['reads']),'RELATIVE pointers',len(info['slots']))
    roots = info['reader']['roots']
    print('three decoder raw equal lengths',*[x['raw_equal'] for x in roots.values()])
    print('shape equal after excluding 270 rel32 per decoder',*[x['shape_equal'] for x in roots.values()])
    print('Exchange sibling checks',len(info['exchange_controls']),'pvs',info['pvs']['children'])
    for model,res in cases.items():
        print(model,'size',res['size'],'offsets',res['equal_offsets'],'of',len(rows))
    print('negative controls rejected',len(failures),'baseline rechecked')
    for name,b in outputs.items():
        path = HERE/name
        if mode:
            path.write_bytes(b)
        need(path.read_bytes()==b,'replay mismatch '+name)
        print(digest(b),name)


if __name__=='__main__':
    main()
