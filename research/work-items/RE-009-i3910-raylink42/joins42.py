"""Further disjoint hypotheses when first-use order alone leaves ties."""
import capstone
import struct
from model import require, only, sha, destination, cleared, SCOPE, FORWARD
from collections42 import tables_used, linked


def dis(view,a):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    return list(cs.disasm(view.body(a),a))


def check_call(view,owner,site,expected):
    b = view.body(owner)
    off = site-owner
    require(b[off]==0xe8 and destination(b,owner,off+1)==expected, 'call '+hex(site))


def cleanup(view, owner, offset):
    b = view.body(owner)
    needle = b'\x48\x8d\xbb'+struct.pack('<I',offset)+b'\xe8'
    j = b.index(needle)
    require(b.count(needle)==1, 'ambiguous cleanup site')
    return destination(b,owner,j+8)


def drop_signature(view,drop):
    b = view.body(drop)
    require(len(b)==139 and b[118]==0xe8,'set cleanup')
    inner = destination(b,drop,119)
    child = view.body(inner)
    fields = [i.address-inner+i.disp_offset for i in dis(view,inner)
              if i.disp_size==4 and '[rip ' in i.op_str]
    require(len(child)==938 and len(fields)==8, 'set iterator cleanup')
    return dict(outer=sha(cleared(b,[119])), inner=sha(cleared(child,fields)),
                got=[hex(destination(child,inner,k)) for k in fields
                     if view.contains('.got',destination(child,inner,k),8)])


def owner_evidence(view, geometry, pos, by_region):
    # The first run supplied independent anchors for two owners' address
    # sets. Compare a full cleanup helper and its iterator in each region.
    m = 0x3bca370
    parent = only({d[2] for d in view.tables.values() if d[3]==m}, 'parent cleanup')
    address = pos[m][0xc9]
    signature = drop_signature(view,view.tables[address][2])
    matches = []
    for a,offset in [(m,1480),(0x3d24e80,344),(0x3d25f00,208)]:
        owners = sorted({d[2] for d in view.tables.values() if d[3]==a})
        drop = owners[0]
        same = cleanup(view,drop,offset)
        require(signature==drop_signature(view,same), 'cleanup differs '+hex(same))
        matches.append([hex(drop),offset,hex(same)])
    # No direct access to +1456..+1479 in this receiver's destructor.
    # Retain the hypothesis of an unowned 24-byte record in the same
    # preceding descriptor range as the earlier field loops.
    for i in dis(view,parent):
        for op in i.operands:
            if op.type==capstone.CS_OP_MEM and i.reg_name(op.mem.base)=='rbx':
                require(not 1456<=op.mem.disp<1480,'direct access in 24-byte interval')
    other = only((p for p in by_region if view.tables[p][:3]==(24,8,0) and
                  p<pos[m][0x1d]), 'unowned predecessor')
    actor = view.tables[other][3]
    ts = linked(view,actor,(12,4))
    require(view.tables[ts][4]==FORWARD, 'clock inside the unowned record')
    return dict(parent=hex(parent), other=hex(other), address_set=hex(address),
                cleanup=matches,signature=signature),other,address


def form(view,actor,off,expected):
    b = view.body(actor)
    require(b[off:off+len(expected)]==expected,'instruction at '+hex(actor+off))


def additions(view, geometry, pos, length, roles):
    # Methods and first-use regions come from the exterior tables and LEAs.
    # The type hypotheses below are cross-checked after the freeze. They do
    # not grant ABI identities or ownership of any descendant body.
    tables = view.tables
    def actor(t):
        return tables[t][3]
    def before(low,high):
        return [p for p in sorted(tables) if low<=p<high]
    def links(t, layout):
        return [p for p in tables_used(view,actor(t)) if tables[p][:2]==layout]
    def field(a,off):
        return only({k for o,k in geometry['roots'][hex(a)]['stack'] if o==off},
                    'receiver offset '+hex(off))
    out = {}
    def add(a,off,table,reason):
        k = field(a,off)
        require(k not in pos[a] and k not in out.setdefault(a,{}),'duplicate prediction')
        width = dict(geometry['roots'][hex(a)]['widths'])[k]
        require(tables[table][0]<=width,'descriptor would overlap')
        out[a][k] = dict(address=table,reason=reason,receiver=off)
    t0,ftr,misc,stake,context,bridge = (0x3bca370,0x3d24e80,0x3d25f00,
                                       0x3d26c30,0x43037c0,0x44e7090)
    general = before(length,pos[ftr][0x19])
    ow,unowned,address = owner_evidence(view,geometry,pos,general)
    add(t0,1456,unowned,'no cleanup access and preceding unowned record')
    add(ftr,344,address,'same set cleanup and iterator')
    add(misc,208,address,'same set cleanup and iterator')

    # Two successive visible actors in the same descriptor block emit the
    # direct count, raw boolean and the packed time. The context and exchange
    # readers supply checks for the boolean arms and the time pair.
    flag = linked(view,0x3d24cb0,(1,1))
    require(flag in tables_used(view,0x3d25de0) and flag in tables_used(view,0x3d1cac0)
            and length in tables_used(view,0x3d24cb0), 'flag and word cohort')
    timestamp = only((p for p in general if tables[p][:2]==(12,4) and tables[p][4]==FORWARD),
                     'packed clock')
    amount = [int(p,16) for p in geometry['roots'][hex(ftr)]['unseen']
              if tables[int(p,16)][0]==8]
    require(len(amount)==2 and amount[1]-amount[0]==40 and
            tables[amount[0]][4]==tables[amount[1]][4], 'new amount pair')
    for p in amount:
        require(len(links(p,(8,8)))==len(links(p,(0,1)))==1,'amount wrapper')
    # RE-004-fees-tracker-field, the independently compiled FeeTracker writer.
    for off,helper in [(0x5679a82,0x56771f0),(0x5679aaa,0x5678310),
                       (0x5679ad2,0x5673c40),(0x5679b12,0x56783a0)]:
        check_call(view,0x56795d0,off,helper)
    for off,k in [(0x5679a6e,368),(0x5679a91,376),(0x5679ab9,384),(0x5679af9,392)]:
        form(view,0x56795d0,off-0x56795d0+3,struct.pack('<I',k))
    unsigned = only((t for t in tables_used(view,0x3d27930) if
                     t!=length and tables[t]==tables[length]),'non-count word')
    require(all({length,unsigned}<=set(tables_used(view,a)) for a in (0x3d267c0,0x3d27bd0)),
            'repeated distinct words')
    add(ftr,368,unsigned,'u64 prior to two wrapped amounts, separate from usize')
    add(ftr,376,amount[0],'first non-plain amount in writer order')
    add(ftr,384,amount[1],'second non-plain amount in writer order')
    add(ftr,392,flag,'trials_disabled boolean with tail padding')

    # RE-008-exchange-misc-offsets-115 and RE-004-i3908-exchange-misc-decoder-115.
    for site,helper in [(0x490dde0,0x586a170),(0x490e0a5,0x586a170),
                        (0x490dee9,0x4d440e0),(0x490df4d,0x47b2fe0),
                        (0x490e0e9,0x47922c0),(0x490e1e1,0x4e36ad0),
                        (0x490dd9b,0x4ff2810)]:
        check_call(view,0x490d9b0,site,helper)
    p,q = [int(t,16) for t in geometry['roots'][hex(misc)]['tables'] if tables[int(t,16)][0]==16]
    require(view.body(actor(p))[7:10]==bytes.fromhex('833f01') and
            view.body(actor(q))[7:11]==bytes.fromhex('807f0802'), 'option branches')
    add(misc,0,p,'duration option, dword tag 1')
    add(misc,160,q,'byte at +8, absent value 2')
    add(misc,244,flag,'same two boolean reader calls')
    add(misc,200,length,'mtpt usize as in length')
    add(misc,232,timestamp,'packed time with dword and qword')
    # The previously placed 16-byte option carries a zero check and one
    # pair. The pair visits its last word before its nonzero first word.
    wrapper = pos[t0][0x123]
    inner = only(links(wrapper,(16,8)), 'nonzero pair')
    a = actor(inner)
    require(view.body(a).startswith(bytes.fromhex('4883ec484889f0488d4f08')), 'reversed pair')
    ordered = sorted((pc,t) for t in tables_used(view,a) for pc,v in view.uses[t] if v==a)
    require(len(ordered)==2 and all(tables[t][:2]==(8,8) for pc,t in ordered),
            'nonzero and plain words')
    special = only((t for t in general if tables[t]==tables[ordered[1][1]]), 'nonzero word')
    add(misc,192,special,'aci NonZeroU64, same pair of methods as the nonzero word')

    # Independent RE-008 CStaking map reader models these as BucketGuard,
    # Option<Wei>, Wei, Time and Duration in a 26-field record. The same
    # grouping in an exterior receiver is more specific than width alone.
    peer = 0x3d1ebc0
    peer_tables = tables_used(view,peer)
    require(len(peer_tables)==5 and special in peer_tables,'mixed amount/guard actor')
    staged_map = actor(pos[stake][field(stake,520)])
    staged = only((p for p in tables_used(view,staged_map) if
                   tables[p][:2]==(8,8) and p!=length),'staged reward value')
    require(staged in peer_tables,'exterior amount')
    optional = only((t for t in peer_tables if tables[t][:2]==(16,8) and
                     any(tables[u]==tables[staged] for u in links(t,(8,8)))), 'optional reserve')
    guard = only((p for p in peer_tables if tables[p][:2]==(16,8) and p!=optional),
                 'guard in exterior tuple')
    # Recover the reversed pair from complete exterior code. The first
    # method pair consumes +8, the next one consumes +0.
    form(view,actor(guard),0x30,bytes.fromhex('4c8d7708'))
    guard_calls = [view.pointer[i.address+i.size+i.disp] for i in dis(view,actor(guard))
                   if i.mnemonic in ('call','jmp') and '[rip ' in i.op_str]
    require(len(guard_calls)==4 and guard_calls[:2]==[tables[length][4],actor(length)] and
            guard_calls[-1]==actor(special), 'reversed guard method pair')
    add(misc,176,guard,'reversed u64 and nonzero bucket pair')
    add(stake,680,guard,'same bucket guard at three positions')
    add(stake,776,staged,'Wei linked by staged-reward value')
    add(stake,136,optional,'option using matching Wei methods')
    add(stake,860,flag,'AllowAllValidators, boolean before trailing padding')
    require(timestamp in tables_used(view,actor(pos[stake][field(stake,424)])), 'signer clock')
    add(stake,848,timestamp,'Time reused in the signer clock collection')
    duration = only(links(p,(8,8)), 'duration item')
    duration_base = only((t for t in tables_used(view,0x3d24cb0)
                          if tables[t]==tables[duration]), 'duration wrapper')
    add(stake,832,duration_base,'same Duration pair as optional duration')

    # Independent RE-010-i3919-exchange-context-serialize and RE-001-i11359-w15n9-context-writer.
    context_calls = [(0x421d794,0x4648c20),(0x421d7ff,0x4200260),(0x421d825,0x4648c20),
                     (0x421d84f,0x4653d90),(0x421d87a,0x46459a0),(0x421d8a5,0x4658bf0),
                     (0x421d8d0,0x4658bf0),(0x421d8fb,0x4648c20),(0x421d926,0x4648c20),
                     (0x421d951,0x4648c20),(0x421d962,0x4308110),(0x421d985,0x4649840),
                     (0x421d9ab,0x4648c20)]
    for call,helper in context_calls:
        check_call(view,0x421d730,call,helper)
    hardfork,round_,nonce = map(lambda t:int(t,16),geometry['roots'][hex(context)]['tables'])
    require([tables[t][0] for t in (hardfork,round_,nonce)]==[16,8,8] and
            round_ in links(hardfork,(8,8)), 'version and round')
    nonce_code = view.body(actor(nonce))
    require(nonce_code[:2]==bytes.fromhex('ff25') and
            view.pointer[destination(nonce_code,actor(nonce),2)]==view.pointer[roles['u64_visit']],
            'word forwarding')
    cands = before(linked(view,actor(unowned),(12,4)),hardfork)
    bit = only((t for t in cands if tables[t][:2]==(1,1) and actor(t)==actor(flag)), 'context flag')
    option = only((t for t in cands if tables[t][:2]==(16,8) and view.body(actor(t))[7:10]==
                   bytes.fromhex('833f01') and any(actor(j)==actor(length) for j in links(t,(8,8)))),
                  'optional integer')
    add(context,24,hardfork,'16-byte pair, compact context version and round')
    add(context,0,option,'dword-tagged transaction index with plain word')
    add(context,48,round_,'round shared with hardfork second word')
    add(context,96,linked(view,actor(unowned),(12,4)),'disjoint 12-byte clock in previous visitor')
    add(context,80,nonce,'unshared forwarded word, separate system_nonce serializer')
    add(context,120,bit,'raw use_system_nonce boolean at tail')
    # RE-009-abci-binary-context-115 distinguishes five direct integer
    # fields from mac. The former share the hardfork version reader, the
    # latter the transaction index and the same usize reader as mtpt.
    direct, machine = 0x64e2580, 0x64dfeb0
    require((view.pointer[direct],view.pointer[machine])==(0x348e980,0x14b7aa0),'integer reader')
    reader_sites = []
    for a,amount in [(0x30d1c60,8),(0x32b03e0,3),(0x451c540,1)]:
        raw = view.body(a)
        calls = [(i.address,i.address+i.size+i.disp) for i in dis(view,a)
                 if i.mnemonic=='call' and '[rip ' in i.op_str and
                 i.address+i.size+i.disp in (direct,machine)]
        require(len(calls)==amount,'Context integer calls')
        require(sum(slot==machine for _,slot in calls)==int(a!=0x32b03e0),'integer partition')
        reader_sites += [[hex(pc),hex(slot)] for pc,slot in calls]
    version = only((t for t in links(hardfork,(8,8)) if t!=round_), 'hardfork version')
    require(tables[version]==tables[length],'version primitive')
    # n_keep is the fourth field in both independent EpochTracker models.
    epoch_count = only((t for t in cands if tables[t]==tables[length] and
                        all(t in tables_used(view,x) for x in (0x43085b0,0x43086b0))),
                       'epoch count')
    require(version!=epoch_count and round_ in tables_used(view,0x43086b0),'distinct integer types')
    add(context,16,version,'u64 as in the hardfork version')
    add(context,88,epoch_count,'usize as in EpochTracker n_keep')
    # Bridge2's disjoint writer loads dvpd as a double and oaw as a dword.
    for site,n in [(0x44d2370,0x3a7),(0x291e600,0x3b0),(0x5afb950,0x3a4)]:
        form(view,site,0x260,bytes.fromhex('f2410f1086c0010000'))
        form(view,site,n,bytes.fromhex('458b86e4010000'))
    floating = only(
        (t for t in tables_used(view,0x44e6290) if tables[t][:2]==(8,8) and
         view.body(actor(t)).startswith(bytes.fromhex('534883ec20f20f1007'))),'duration double')
    br = before(linked(view,0x44e66c0,(8,8)),pos[bridge][0x1d])
    short = only((t for t in br if tables[t][:2]==(4,4) and not tables[t][2]), 'local dword')
    wrapped = only((t for t in tables_used(view,0x44e6290) if tables[t]==tables[duration]),
                   'bridge duration action')
    word = view.body(actor(wrapped))
    require(word[:2]==bytes.fromhex('ff25') and view.pointer[destination(word,actor(wrapped),2)]==
            actor(floating), 'forwarded float')
    add(bridge,448,wrapped,'dvpd Duration via a forwarded double')
    add(bridge,484,short,'three external oaw dword loads')
    return out,dict(cleanup=ow, reader_sites=reader_sites, bridge_plain_float=hex(floating), guard_calls=list(map(hex,guard_calls)), context_writer=[[hex(a),hex(b)] for a,b in context_calls],
                    additional={hex(a):{hex(k):{**d,'address':hex(d['address'])}
                                        for k,d in r.items()} for a,r in out.items()})
