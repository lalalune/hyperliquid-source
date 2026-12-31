"""RE-012 #115 slow read. All address references are linked virtual addresses."""
import argparse
import json
import struct
import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from pathlib import Path
from runner import HERE, LABEL, LOCKS, Reader, require, x
from compare import compare, digest

ROOT = HERE.parents[2]
WRAPPERS = {
    0x5647720: 0x4e46b50, 0x5647da0: 0x4e45700, 0x5648400: 0x4e47060,
    0x5648a30: 0x4e47ca0, 0x5649060: 0x4e44fd0, 0x5649df0: 0x4e462b0,
}
CALLS = {
    0x5a396c4: 0x5648400, 0x5648447: 0x4e47060, 0x4e47188: 0x4f253f0,
    0x4e47263: 0x4f253f0, 0x4f25468: 0x4fc4770, 0x4f25c36: 0x4fc4770,
    0x4fc488c: 0x5a39880, 0x4fc49e9: 0x5a39880, 0x4fc4d92: 0x4f09eb0,
    0x4fc4db2: 0x4f09eb0, 0x4fc4dc7: 0x59e8b20, 0x4fc4de0: 0x59e8b20,
    0x564885e: 0x51eaff0,
}
SLOTS = {
    0x64e0990:0x1629690, 0x64e1010:0x1547530, 0x64eb1a8:0x4770c90, 0x64e0fd8:0x5bb1a60,
    0x64e0fe8:0x5bb2110, 0x64e01f8:0x5bb59d0, 0x64e0f38:0x5bb5650, 0x64b7070:0x5a398a0,
}
LOCS = {
    0x649ee38: ('net_utils/src/rw_lock.rs',125,37),
    0x64aa860: ('base/src/bucket_guard.rs',118,21),
    0x649db00: ('base/src/u.rs',531,9),
}
NAMES = ['GossipConfigInner','root_node_ips','try_new_peers','chain','reserved_peer_ips',
         'n_gossip_peers','split_client_blocks']


def evidence(im):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    rel = im.relative()
    reader = Reader(im)
    raw = reader.raw
    for addr, dst in SLOTS.items():
        require(rel[addr] == dst,'relocation')
    for addr, expected in LOCS.items():
        require(im.location(addr,rel) == expected, 'location')

    functions, insns = {}, {}
    starts = set(WRAPPERS) | set(WRAPPERS.values()) | set(CALLS.values())
    starts |= {0x5a39630,0x5656a20,0x5649680,0x51adf60,0x51addb0,0x509b5b0}
    for start in sorted(starts):
        _, end = im.exact_fde(start)
        code = raw(start,end-start)
        rows = list(decoder.disasm(code,start))
        require(rows[-1].address+rows[-1].size == end, 'incomplete decode')
        insns.update((i.address,i) for i in rows)
        functions[hex(start)] = dict(end=hex(end), offset=im.offset(start), bytes=len(code),
                                     count=len(rows), sha256=digest(code))

    def group(start):
        end = im.exact_fde(start)[1]
        return [i for va,i in insns.items() if start <= va < end]

    def rip(i):
        return [i.address+i.size+o.mem.disp for o in i.operands
                if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]

    def direct(i, dest):
        return i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == dest

    def fact(i):
        return [hex(i.address), i.bytes.hex(), i.mnemonic+' '+i.op_str]

    for addr, target in CALLS.items():
        require(direct(insns[addr],target),'direct edge')
    for va in [0x4fc48e7,0x4fc4a44,0x564846b]:
        require(rip(insns[va]) == [0x64e0990], 'utc_now')
    init = []
    for va,at,value in [(0x5649bfa,0x128,10**9), (0x5649c75,0xb50,0),
                        (0x5649c80,0xb58,60000), (0x5649c8b,0xb60,525600), (0x5649c96,0xb68,0)]:
        i = insns[va]
        a,b = i.operands
        require(i.mnemonic == 'mov' and a.type == X86_OP_MEM and a.mem.disp == at
                and i.reg_name(a.mem.base) == 'r14' and b.type == X86_OP_IMM and b.imm == value,
                'constructor')
        init.append(fact(i))

    fields = []
    fmt = group(0x5656a20)
    pointer = 0x92a793
    for name in NAMES:
        item, = [i for i in fmt if rip(i) == [pointer]]
        size = next(i for i in fmt if item.address < i.address < item.address + 48
                    and i.mnemonic == 'mov' and i.op_str.startswith('edx,'))
        require(size.operands[1].imm == len(name), 'field length '+name)
        require(raw(pointer,len(name)) == name.encode(), 'field spelling')
        fields.append(dict(name=name, name_va=hex(pointer), start=fact(item), length=fact(size)))
        pointer += len(name)
    require(pointer == 0x92a7f5 and raw(pointer,len(LABEL)) == LABEL, 'adjacent literal')
    require(sum(i.mnemonic=='call' and i.op_str=='r14' for i in fmt) == 6
            and not any(pointer in rip(i) for i in fmt), 'six fields')
    require(struct.unpack('<dd',raw(0x453530,16)) == (.01,.05),'observer limits')
    wrappers = {}
    for start, target in WRAPPERS.items():
        body = group(start)
        def only(pred):
            i, = [i for i in body if pred(i)]
            return i
        call = only(lambda i: direct(i,target))
        label = only(lambda i: 0x92a7f5 in rip(i))
        limits = only(lambda i: 0x453530 in rip(i))
        timing = only(lambda i: direct(i,0x51eaff0))
        record = only(lambda i: 0x64e1010 in rip(i))
        words = [i for i in body if any(o.type == X86_OP_MEM and o.mem.disp in
                 (0xb50,0xb58,0xb60,0xb68) for o in i.operands)]
        acquire, release = [i for i in words if i.mnemonic == 'lock cmpxchg']
        reset,load,save = [i for i in words if '+ 0xb68]' in i.op_str]
        seq = [call,acquire,label,limits,reset,timing,record,load,save,release]
        require([i.address for i in seq] == sorted(i.address for i in seq),'wrapper order')
        require(raw(load.address+load.size,14) == bytes.fromhex('48ffc048c7c1ffffffff480f45c8'),
                'saturating increment')
        wrappers[hex(start)] = dict(sites=list(map(fact,seq)), words=list(map(fact,words)))
    sites = set(CALLS) | set(LOCKS) | {0x4fc48e7,0x4fc4a44,0x564846b,0x4fc4d26,0x509b609}
    for begin,end in [(0x4e47147,0x4e4718d),(0x4f25401,0x4f2540f),(0x4fc4864,0x4fc4971),
                      (0x4fc49d9,0x4fc4a6e),(0x4fc4d2c,0x4fc4d63),(0x5648471,0x564855a),
                      (0x5648895,0x56488fa)]:
        sites.update(va for va in insns if begin <= va < end)
    return dict(fdes=functions, locations={hex(k):v for k,v in LOCS.items()},
                slots={hex(k):hex(v) for k,v in SLOTS.items()}, constructor=init, debug_fields=fields,
                read_wrappers=wrappers, instructions=[fact(insns[v]) for v in sorted(sites)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('executables',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    a,b = args.executables
    for exe in (a,b):
        require(exe.resolve().is_relative_to(ROOT/'work') and exe.name=='visor_read','client path')
    require(not a.samefile(b),'duplicate client')
    im = x.load_image()
    proof = evidence(im)
    result,changes,tsv,reader = compare(im,[a,b])
    info = dict(target_sha256=x.SHA256,**result)
    trace = {}
    for pc in reader.seen:
        start = hex(im.fde(pc)[0])
        trace[start] = trace.get(start,0)+1
    record = dict(**info, **proof, reached_sites=dict(sorted(trace.items())), changes=changes)
    for name,body in [('records.json',json.dumps(record,indent=2, sort_keys=True)+'\n'),('cases.tsv',tsv)]:
        if args.write:
            (HERE/name).write_text(body)
        require((HERE/name).read_text()==body, 'drift '+name)
    print(json.dumps(info,sort_keys=True))


if __name__ == '__main__':
    main()
