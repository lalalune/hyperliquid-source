"""RE-006 #3915. Offline #115 finalizer and unwind replay. No native node execution."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-010-node115-spot-whole-call'))
from spot_replay import Spot, FUNDS, r, x
from grow_family_panic_static import _decode_lsda

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PERP, SPOT = 0x23ce3e0, 0x23d0600
EXTENTS = {
    PERP: (0x23d05fa, 0x218414), SPOT: (0x23d278a, 0x218528),
    0x23d4140: (0x23d4784, 0), 0x23d3af0: (0x23d4134, 0),
}
LIMIT = 1 << 63
USERS = [r.USERS[k] for k in 'ABC']
def name(raw):
    return 'ABC'[USERS.index(raw)]
def values(*fields):
    return ' '.join(map(str, fields))
def csv(rows):
    return ','.join(map(str, rows)) or '-'
def opt(w, at):
    return w.q(at+8) if w.q(at) == 1 else '-'
def vec(w, at):
    assert w.q(at+16)<1024
    return [w.q(w.q(at+8)+8*i) for i in range(w.q(at+16))]
def builder(w, at):
    if w.q(at)==LIMIT:
        return '-'
    p,n=w.q(at+8),w.q(at+16)
    assert n<=128
    return ':'.join([w.b(p,n*32).hex() or '-',str(w.q(at+24)),w.b(at+32,20).hex()])
def core(w,c):
    return values(opt(w,c),opt(w,c+16),opt(w,c+32),csv(vec(w,c+48)),
        w.q(c+72),w.q(c+80),builder(w,c+88),w.q(c+144),w.q(c+152),
        w.u(c+160,1),w.b(c+162,16).hex() if w.u(c+161,1) else '-',w.u(c+178,1))
def clock(w,a):
    return values(*(w.u(a+4*i,4) for i in range(3)))

def sorted_map(w, at, stride, base, key_off, count_off, key_size=8):
    if w.q(at)!=LIMIT:
        return [(a, a+base) for a in w.ring_rows(at,stride)]
    out=[]
    def walk(node,height):
        count=w.u(node+count_off,2)
        for i in range(count+1):
            if height:
                walk(w.q(node+((count_off+9)&~7)+8*i),height-1)
            if i<count:
                out.append((node+key_off+i*key_size,node+(96 if key_size==8 else 8)+i*(stride-base)))
    if w.q(at+24):
        walk(w.q(at+8),w.q(at+16))
    assert len(out)==w.q(at+24)
    return out

def members(w,a):
    out=[]
    def walk(node,h):
        count=w.u(node+0x62,2)
        for i in range(count+1):
            if h:
                walk(w.q(node+0x68+i*8),h-1)
            if i<count:
                out.append(w.q(node+8+i*8))
    if w.q(a+16):
        walk(w.q(a),w.q(a+8))
    assert len(out)==w.q(a+16)
    return csv(out)

def state(w):
    b=w.B
    assert all(w.q(b+off)<1024 for off in (16,0x48,0x90,0x100))
    lines=[values('B',w.q(b+0x110),w.q(b+0x108),w.q(b+0x118),w.q(b+0x98),w.q(b+0xa0))]
    for a in w.index_rows(b,24):
        lines.append(values('I',w.q(a+8),w.q(a+16)))
    for i in range(w.q(b+0x90)):
        a=w.q(b+0x88)+272*i
        if w.q(a)==2:
            lines.append(values('V',w.q(a+8)))
        else:
            lines.append(values('R',opt(w,a),opt(w,a+16),w.q(a+0xf0),name(w.b(a+0xf8,20)),
                w.q(a+0xe0),w.q(a+0xe8),w.u(a+0x10c,1),w.u(a+0x10d,1),
                w.u(a+0xdc,4) if w.u(a+0xd8,4) else '-',core(w,a+32)))
    for side in (0,1):
        half=b+0xa8+32*side
        if w.q(half)==LIMIT:
            lines.append(values('H',side))
        for key,l in w.level_rows(half):
            assert w.q(l+72)<1000 and w.q(l+104)<1000
            queue=csv(values(w.q(a),w.u(a+8,4),clock(w,a+16)).replace(' ',':')
                for a in w.ring_rows(l+0x30,32))
            pri=csv(values(w.q(a),w.u(a+8,4),w.q(a+16)).replace(' ',':')
                for a in w.ring_rows(l+0x50,24))
            lines.append(values('L',side,key,opt(w,l),opt(w,l+16),opt(w,l+32),
                w.q(l+0x70),w.q(l+0x78),queue,pri))
    if w.q(b+0xe8)==LIMIT:
        lines.append('W')
    for user,u in sorted_map(w,b+0xe8,112,24,0x3d0,0x4ae,20):
        who=name(w.b(user,20))
        lines.append(values('U',who,members(w,u+64),csv(w.q(a) for a in w.ring_rows(u,8)),
            int(w.q(u+32)==LIMIT)))
        for oid,t in sorted_map(w,u+32,224,8,8,0x9aa):
            normal=w.q(t)==2
            c=t+normal*8
            tail=values(w.q(c+184),w.u(c+192,1),w.u(c+193,1)) if normal else values(
                w.u(c+184,4),w.q(c+192),w.q(c+200),w.q(c+208))
            lines.append(values('T',who,w.q(oid),int(normal),core(w,c),tail))
    for a in w.index_rows(b+0x38,160):
        both=[[(w.b(k,16).hex(),w.q(k+24)) for k in w.index_rows(a+way,32)] for way in (0,56)]
        assert sorted(both[0])==sorted(both[1])
        lines.append(values('C',name(w.b(a+136,20)),*(csv(f'{k}:{oid}' for k,oid in pairs) for pairs in both)))
    return lines

def row(w,a):
    assert w.q(a+64)<1024 and max(w.q(a+i+16) for i in (0,24,72))<4096
    strings=[w.b(w.q(a+i+8),w.q(a+i+16)).hex() for i in (0,24,72)]
    kids=[row(w,w.q(a+56)+168*i) for i in range(w.q(a+64))]
    return values('D',*strings,*(w.q(a+i) for i in range(96,144,8)),
       *(w.u(a+i,1) for i in range(144,148)),
       w.b(a+149,16).hex() if w.u(a+148,1) else '-',w.u(a+165,1),len(kids)) + ''.join('\n'+kid for kid in kids)

def events(w,ev,spot):
    out=[]
    assert w.q(ev+16)<=16
    for i in range(w.q(ev+16)):
        a=w.q(ev+8)+i*(712 if spot else 696)
        tag=w.q(a)
        if tag==2:
            out.append(values('E',tag,w.q(a+8),w.q(a+32),w.q(a+40),w.q(a+48),name(w.b(a+56,20)),w.u(a+76,1)))
        else:
            assert tag==3 and w.q(a+8)==LIMIT
            out.append(values('E',tag,w.q(a+8),clock(w,a+240),name(w.b(a+252,20)),
                w.u(a+272,1),builder(w,a+184)))
            out.append(row(w,a+16))
    return out

def owned(w,n):
    a=w.zero(n)
    w.live[a]=n
    return a
def children(w,c,ids):
    p=owned(w,8*len(ids))
    w.words(p,*ids)
    w.words(c+48,len(ids),p,len(ids))
    return p
def add_builder(w,c):
    p=owned(w,96)
    w.memory.put_bytes(p,bytes(range(96)))
    w.words(c+88,3,p,2,771)
    w.memory.put_bytes(c+120,USERS[2])
    return p

def tree(w,at,key,key_off,count_off,value_off,kind):
    # Single-node synthetic transition into the large-map lookup. The target
    # itself decides whether to demote on entry/removal.
    old=w.q(at+8)+w.q(at+16)*(kind+(24 if key==20 else 8))
    node=owned(w,(count_off+9)&~7)
    w.words(node,0)
    w.memory.put_bytes(node+key_off,w.b(old,key))
    w.memory.put_bytes(node+value_off,w.b(old+(24 if key==20 else 8),kind))
    w.memory.write(node+count_off,2,1)
    w.words(at,LIMIT,node,0,1)
    return node+value_off

# Reuse the immutable relocated ELF. Restore every writable memory region,
# allocator and register/flag domain before preparing the next fixture.
def initial(image,spot):
    if not hasattr(image,'initial'):
        image.initial={}
    if spot not in image.initial:
        w=(Spot if spot else r.World)(image)
        w.build(USERS,*([[(FUNDS,FUNDS)]*3] if spot else [10**12]))
        w.memory.write(w.S+0xa70,1,1)
        m=w.memory
        image.initial[spot]=(w,w.step,bytes(m.heap),bytes(m.stack),bytes(m.data),w.top,w.live.copy())
    w,step,heap,stack,data,top,live=image.initial[spot]
    w.step=step
    w.memory.heap[:]=heap
    w.memory.stack[:]=stack
    w.memory.data[:]=data
    w.top=top
    w.live=live.copy()
    w.logs.clear()
    w.unsupported_flags.clear()
    w.cf=w.zf=w.sf=w.of=w.pf=False
    w.xmm=[0]*16
    w.step_limit=3_000_000
    return w

def trigger_tree(w, at):
    # Thirteen distinct IDs in three nodes. The root owns 222, the leaves
    # six IDs each. The repeated template owns no allocated vectors.
    sample=w.b(w.q(at+8)+8,216)
    assert w.q(w.q(at+8)+8+8+48)==0 and w.q(w.q(at+8)+8+8+88)==LIMIT
    def node(ids, parent=0, parent_index=0):
        p=owned(w,0x9b0 if parent else 0xa10)
        w.words(p,parent)
        w.memory.write(p+0x9a8,2,parent_index)
        w.memory.write(p+0x9aa,2,len(ids))
        for i,key in enumerate(ids):
            w.words(p+8+i*8,key)
            w.memory.put_bytes(p+0x60+216*i,sample)
        return p
    root=node([222])
    w.words(root+0x9b0,node(range(216,222),root,0),node(range(223,229),root,1))
    w.words(at,LIMIT,root,1,13)


def make_fixture(image,spot,case):
    w=initial(image,spot)
    lots=40000 if spot else 500
    target,who,reason=100,0,2
    owned_buffers=[]
    def place(user=0,side=0,price=50000,n=lots,client=None,priority=0):
        out,_=w.place(USERS[user],side,price,n,0 if priority else 2,0,client,priority)
        assert w.q(out)!=LIMIT and w.u(out+0x51,1)==int(not (case=="partial" and user==1)), (case,spot,hex(w.q(out+8)))
    if case!='empty':
        place(side=int(case=='ask'),client=bytes([11])*16 if case.startswith('client') else None)
    if case in ('head','middle','tail','partial','peer','linked','client_old','client_new','cursor',
                'bad_prev','bad_next','vacant_next','unwind_count','unwind_release','unwind_grow','unwind_close'):
        if case=='partial':
            place(1,1,n=lots//2)
        else:
            place(int(case in ('head','tail')),client=bytes([11])*16 if case.startswith('client') else None)
            if case in ('middle','tail','linked','bad_prev','bad_next','vacant_next','cursor','peer'):
                place()
    if case in ('priority','expired','queue','priority_cursor'):
        place(priority=3)
        place(priority=5)
        if case=='expired': w.clock(145)
        if case=='queue':
            # Only the priority ring is due.
            w.words(w.q(w.B+0x88)+0xb8,300000)
            w.clock(145)
        target=100 if case=='priority_cursor' else 101
    if case in ('middle','bad_prev','bad_next','vacant_next','client_new','cursor'):
        target=101
    if case=='tail': target=102
    if case in ('miss','bad_group_miss'): target=919
    if case=='wrong_finalizer_user': who=1
    if case=='reason': reason=17
    if case=='reason_max': reason=255
    if case=='reuse':
        # Free the only slot, then let genuine placement reuse the head.
        u=w.new(20,USERS[0]); ev=w.zero(24); w.words(ev,0,8,0)
        assert w.call(SPOT if spot else PERP,(w.B,100,u,w.S,ev,2))&255==1
        place(0,1)
        target=101
    if case.startswith('active_many'):
        for _ in range(13): place()
        target={'active_many_front':100,'active_many_middle':106,'active_many_last':113}[case]
    slab=w.q(w.B+0x88)
    c=slab+32
    if case=='active_other':
        u=w.ring_rows(w.B+0xe8,112)[0]+24
        w.words(w.q(u+64)+8,999)
    if case.startswith('tree_miss'):
        w.words(c+144,49995 if case.endswith('left') else 50005)
        tree(w,w.B+0xa8,8,0x588,0x5e2,0,128)
    if case.startswith('outer_miss'):
        # Missing user on both sides of a one-node map during all link edits.
        owned_buffers.append(children(w,c,[932]))
        w.words(c+16,1,933,1,934)
        if case.endswith('left'):
            who=1
            w.memory.put_bytes(slab+0xf8,USERS[1])
        else:
            a,=w.ring_rows(w.B+0xe8,112)
            w.memory.put_bytes(a,USERS[1])
        tree(w,w.B+0xe8,20,0x3d0,0x4ae,8,88)
        keys=[w.b(k,20) for k,_ in sorted_map(w,w.B+0xe8,112,24,0x3d0,0x4ae,20)]
        assert keys==[USERS[1-who]] and USERS[who] not in keys
        assert (USERS[who] < keys[0]) == case.endswith('left')
    if case in ('foreign_child','trigger_conflicting_child'):
        place(int(case=='foreign_child'))
        slab=w.q(w.B+0x88)
        c=slab+32
        owned_buffers.append(children(w,c,[101,999,101]))
        w.words(c+272+16,1,100)
    if case in ('foreign_peer','peer_bad_index','peer_vacant'):
        place(int(case=='foreign_peer'))
        slab=w.q(w.B+0x88)
        c=slab+32
        w.words(c+32,1,101)
        w.words(c+272+32,1,100)
        if case=='peer_vacant': w.words(slab+272,2,2)
        if case=='peer_bad_index': w.words(w.q(w.B+8)+24+16,99)
    if case=='peer_loop': w.words(c+32,1,100)
    if case=='peer_missing': w.words(c+32,1,443)
    if case in ('linked','peer'):
        w.words(c+32,1,101)
        w.words(c+272+32,1,102)
    if case=='linked':
        w.words(c+16,1,102)
        w.words(c+272+16,1,100)
        owned_buffers.append(children(w,c,[101,101,999]))
        children(w,c+544,[100,998,100,997,100,100,889])
    if case.startswith('unwind_') or case=='builder':
        owned_buffers.append(add_builder(w,c))
        owned_buffers.append(children(w,c,[101] if case.startswith('unwind_') else [777]))
    if case.startswith('trigger') or case.startswith('trailing'):
        target=222
        user=w.ring_rows(w.B+0xe8,112)[0]+24
        t=owned(w,224)
        w.words(user+32,1,t,0,1)
        normal=case.startswith('trigger')
        w.words(t,target,2)
        c=t+8+8*normal
        w.words(c,int(case!='trigger_position'),lots,0,0,0,0,0,8,0,2 if normal else 10,0,LIMIT)
        w.words(c+144,49000,25200)
        if normal:
            w.words(c+184,52000,256)
        else:
            w.words(c+184,int(case!='trailing_percent'),200,40000,51000)
        if case.endswith(('_builder','_fail','_grow')):
            owned_buffers.append(add_builder(w,c))
        if case=='trigger_link':
            w.words(c+32,1,100)
            w.words(slab+64,1,222)
            w.words(slab+48,1,222)
            owned_buffers.append(children(w,c,[100]))
        if case in ('trigger_peer','trigger_peer_tree','trigger_peer_users','trigger_as_parent'):
            w.words(c+32,1,100)
            w.words(slab+64,1,222)
            target=100
            if case=='trigger_as_parent':
                w.words(slab+48,1,222)
                children(w,c,[777,100,771,100,100])
        if case in ('trigger_self','trigger_tree_self'):
            w.words(c+32,1,222)
        if case=='trigger_parent':
            w.words(c+16,1,100)
            children(w,slab+32,[778,222,778,222,999])
        if case.startswith('trigger_reverse'):
            target=100
            w.words(slab+48,1,222,1,444)
            owned_buffers.append(children(w,slab+32,[222,222,777,110]))
            w.words(c+16,1,100)
            children(w,c,[989,100,804,100,100,777])
        if case in ('trigger_outer_before','trigger_outer_after'):
            who=1
            if case=='trigger_outer_after':
                # Compare a user after the sole row, whose key is now B.
                w.memory.put_bytes(user-24,USERS[1])
                who=0
        if case in ('trigger_seek_before','trigger_seek_after'):
            target=5 if case.endswith('before') else 444
        if case=='trigger_bad_peer':
            w.words(c+32,1,333)
        if case=='trigger_stop':
            w.words(c+192,0)
        if case in ('trigger_tree','trigger_peer_tree','trigger_tree_self','trigger_reverse_tree',
                    'trigger_seek_before','trigger_seek_after','trigger_bad_peer'):
            tree(w,user+32,8,8,0x9aa,0x60,216)
        if case in ('trigger_users','trigger_peer_users','trigger_reverse_tree',
                    'trigger_outer_before','trigger_outer_after'):
            tree(w,w.B+0xe8,20,0x3d0,0x4ae,8,88)
        if case=='trigger_missing_parent':
            w.words(slab+48,1,333)
            tree(w,user+32,8,8,0x9aa,0x60,216)
            target=100
        if case.startswith('trigger_many'):
            trigger_tree(w,user+32)
            target={'trigger_many_left':217,'trigger_many_root':222,
                'trigger_many_right':227,'trigger_many_miss':999}[case]
        if case=='trigger_conflicting_child':
            w.words(t,101)
            w.words(c+16,1,100)
            target=100
        if case=='trigger_conflict':
            target=100
            w.words(t,100)
        if case in ('trigger_signal','trailing_signal','trailing_percent_signal'):
            w.memory.write(c+178,1,1)
        if case=='trailing_percent_signal':w.words(c+184,0)
        if case=='trailing_instant':w.words(c+200,0,0)
        if case=='trailing_off':w.words(c+208,0)
    if case=='tree':
        tree(w,w.B+0xa8,8,0x588,0x5e2,0,128)
    if case=='tree_empty': w.words(w.B+0xa8,LIMIT,0,0,0)
    if case=='no_level': w.words(w.B+0xa8,0,8,0,0)
    if case=='stale_index': w.words(w.q(w.B+8)+16,99)
    if case=='vacant': w.words(slab,2,1)
    if case=='negative': w.words(slab+176,LIMIT)
    if case=='bad_prev': w.words(slab+272+8,99)
    if case=='bad_next': w.words(slab+272+24,99)
    if case=='vacant_next': w.words(slab+544,2,3)
    w.owned_queue=None
    if case=='drop_alloc':
        l=w.level_rows(w.B+0xa8)[0][1]
        assert w.q(l+0x30)==0
        w.owned_queue=owned(w,64)
        w.words(l+0x30,2,w.owned_queue,0,0)
    if case=='drop_empty': assert w.q(w.level_rows(w.B+0xa8)[0][1]+0x30)==0
    if case in ('drop_empty','drop_alloc','underflow_fail','remove_fail'):
        owned_buffers.append(add_builder(w,c))
        owned_buffers.append(children(w,c,[987]))
    if case in ('saturate','underflow_fail'):
        w.words(w.B+0x118,1)
        w.words(w.B+0x98,0)
        w.words(w.level_rows(w.B+0xa8)[0][1]+0x70,1,0)
    if case in ('bad_group','bad_group_miss','trigger_bad_group'): w.words(w.B+0x110,10000)
    if case=='missing_set':
        u=w.ring_rows(w.B+0xe8,112)[0]+24
        w.words(u+64,0,0,0)
    if case=='cursor': w.words(w.level_rows(w.B+0xa8)[0][1]+32,1,1)
    if case=='reduce_queued':
        u=w.ring_rows(w.B+0xe8,112)[0]+24
        q=owned(w,16)
        w.words(q,100,912)
        w.words(u,2,q,0,2)
    if case.startswith(('kind_','trigger_kind_')):
        w.words(c+72,int(case.split('_')[-1]))
    if case in ('trigger_zero','trailing_zero'): w.words(c,1,0)
    if case=='trailing_none':w.words(c,0)
    if case in ('trailing_touch','trailing_below','trailing_max'):
        w.memory.write(c+178,1,1)
        w.words(c+192,40100 if case=='trailing_touch' else 70000 if case=='trailing_below' else 9223372036854775807)
    if case in ('trigger_client','trailing_client'):
        w.memory.write(c+161,1,1)
        w.memory.put_bytes(c+162,bytes([15])*16)
    if case=='position': w.memory.write(slab+0x10c,1,1)
    if case=='zero_qty': w.words(slab+0xe0,0)
    if case=='boundary': w.words(slab+176,(1<<63)-1)
    w.event=ev=w.zero(24)
    w.words(ev,0,8,0)
    if case=='preallocated':
        p=owned(w,2*(712 if spot else 696))
        w.words(ev,2,p,0)
    if case=='unwind_close':
        p=owned(w,712 if spot else 696)
        w.words(ev,1,p,0)
    return w,target,who,reason,owned_buffers
EXTRA = ('foreign_child trigger_conflicting_child trigger_zero trailing_zero trailing_none trailing_touch '
         'trailing_below trailing_max trigger_client trailing_client').split() + [f'{p}kind_{i}' for p in ('','trigger_') for i in range(11)]
DEEP = ('active_other active_many_front active_many_middle active_many_last '
        'tree_miss_left tree_miss_right outer_miss_left outer_miss_right trigger_missing_parent '
        'trigger_many_left trigger_many_root trigger_many_right trigger_many_miss '
        'trigger_release_fail trailing_release_fail '
        'drop_empty drop_alloc underflow_fail remove_fail age_fail').split()
CASES = EXTRA + ('empty miss bid ask reason head middle tail partial reuse cursor priority expired queue '
    'priority_cursor tree tree_empty no_level stale_index vacant saturate missing_set reduce_queued '
    'foreign_peer peer_bad_index peer_vacant peer_loop peer_missing trigger_peer trigger_peer_tree '
    'trigger_peer_users trigger_as_parent trigger_parent trigger_self trigger_tree_self '
    'trailing_signal trailing_percent_signal trailing_instant trailing_off '
    'boundary reason_max preallocated zero_qty position trigger_grow trailing_grow trigger_reverse '
    'trigger_reverse_tree trigger_seek_before trigger_seek_after trigger_outer_before trigger_outer_after '
    'trigger_bad_peer trigger_stop negative bad_prev bad_next vacant_next client_old client_new linked peer builder '
    'trigger trigger_signal trigger_position trigger_builder trigger_link trigger_tree trigger_users '
    'trigger_conflict trailing trailing_percent trailing_builder wrong_finalizer_user '
    'unwind_count unwind_release unwind_grow unwind_close trigger_fail trailing_fail').split() + DEEP
COUNTERS={0x23cf7d9,0x23d025e,0x23d1970,0x23d23fe}
RELEASE={0x23d029c,0x23d2490}
GROW={0x23cf72f,0x23cfab5,0x23cfe5e,0x23d18c7,0x23d1c47,0x23d1ff8}
PANICS={0x23d03d5,0x23d25b2,0x23d03ca,0x23d03ff,0x23d25a7,0x23d25d9,0x23d0451}
LEVEL_PHASES = {
    0x23cf954:'age',0x23d1ae2:'age',
    0x23cfb08:'underflow',0x23d1c9c:'underflow',
    0x23d0110:'remove',0x23d22ba:'remove',
    0x23d012b:'drop',0x23d22d5:'drop',
}
class Unwind(Exception): pass

def landing(image):
    out={}
    for a,(end,table) in EXTENTS.items():
        assert image.exact_fde(a)==(a,end)
        if table:
            _,rows=_decode_lsda(lambda p,n:(image.offset(p),image.blob[image.offset(p):image.offset(p)+n]),table,a)
            for start,n,pad,action in rows:
                if pad and action==0:
                    out[range(start,start+n)]=pad
    return out

def replay(image,pads,spot,case,flip=None):
    w,target,who,reason,owned_buffers=make_fixture(image,spot,case)
    ev=w.event
    call=SPOT if spot else PERP
    inject={'drop_empty':'drop','drop_alloc':'drop','underflow_fail':'underflow',
            'remove_fail':'remove','age_fail':'age','unwind_count':'count','unwind_release':'release','unwind_grow':'grow','unwind_close':'close',
            'trigger_release_fail':'release', 'trailing_release_fail':'release',
            'trigger_fail':'count','trailing_fail':'count','trigger_grow':'grow','trailing_grow':'grow'}.get(case,'-')
    before=[values('case',case,int(spot),target,'ABC'[who],reason,inject,clock(w,w.S+96),w.q(ev))]+state(w)
    step=w.step
    trace=[]
    dispatch=[]
    entries=[]
    entry_pending=None
    entry_sites=(0x23d14a4,0x23d207a) if spot else (0x23cf274,0x23cfedf)
    def owner_rows():
        return {w.b(k,20):v for k,v in sorted_map(w,w.B+0xe8,112,24,0x3d0,0x4ae,20)}
    failure=None
    pads_seen=[]
    edges=set()
    flipped=False
    def monitor(ins):
        nonlocal failure,flipped,entry_pending
        addr=ins.va
        # These are observations on unmodified calls only. Leave branch-control
        # runs free to diverge without rejecting them for changed entry data.
        if flip is None:
            if entry_pending and addr==entry_pending[0]:
                _,out,was_present,callsite=entry_pending
                tag=w.u(out,4)
                assert tag==int(was_present)
                entries.append([hex(callsite),tag])
                entry_pending=None
            if addr in (0x23cf281,0x23d14b1):
                assert owner_rows()[USERS[who]]==w.regs[x.RAX]
        if addr==flip and not flipped:
            assert ins.op=='jcc'
            flipped=True
            return ins.next if w.condition(ins.cc) else ins.target
        if any(lo<=addr<hi for lo,(hi,_) in EXTENTS.items()):
            if ins.op in ('call','calli'):
                target_va=ins.target if ins.op=='call' else w.get(ins.a,8)
                edges.add((addr,target_va))
                e=w.q(ev+16)
                rdi,rsi,rdx,rcx,r8,r9=[w.regs[reg] for reg in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9)]
                if flip is None and addr in entry_sites:
                    assert entry_pending is None and addr==entry_sites[len(entries)]
                    assert target_va==(0x2db8ce0 if spot else 0x2dbb380)
                    assert rsi==w.B+0xe8 and w.b(rdx,20)==USERS[who]
                    entry_pending=(ins.next,rdi,USERS[who] in owner_rows(),addr)
                if addr in COUNTERS:
                    trace.append(values('count',name(w.b(rsi,20)),rdx,rcx))
                    dispatch.append(('count',hex(addr),e))
                    assert rdi==w.S
                    if inject=='count': failure='count'
                if addr in RELEASE:
                    user,asset=(rsi,rdx) if spot else (rdx,rsi)
                    assert rdi==(w.S+0x80 if spot else w.CH)
                    trace.append(values('release',name(w.b(user,20)),asset,rcx&255,r8,r9))
                    dispatch.append(('release',hex(addr),e))
                    if inject=='release': failure='release'
                if addr in GROW:
                    assert rdi==ev
                    dispatch.append(('grow',hex(addr),e))
                    if (inject,e) in [('grow',0),('close',1)]: failure=inject
                if addr in (0x23cfb08,0x23d1c9c):
                    assert rsi==0x642f840
                    trace.append('underflow')
                if addr in LEVEL_PHASES and inject==LEVEL_PHASES[addr]:
                    dispatch.append((inject,hex(addr),e))
                    failure=inject
                if addr in PANICS:
                    failure={0x642f858:'prev',0x642f870:'next'}.get(rdi)
                    if failure is None:
                        failure={0x642f9c8:'price',0x648b990:'group'}[r8]
                if target_va==0x63f0a50:
                    assert rdi==0xdeadbeef
                    raise Unwind
                if failure and not pads_seen:
                    pad,=[pad for span,pad in pads.items() if ins.next-1 in span]
                    pads_seen.append((hex(addr),hex(pad)))
                    # Model an exception at this exact call. The actual landing pad
                    # and all drop glue then run in the interpreter.
                    w.regs[x.RAX]=0xdeadbeef
                    w.regs[x.RDX]=0
                    return pad
        return step(ins)
    w.step=monitor
    w.real.hit.clear()
    w.seen.clear()
    w.steps=0
    w.stubbed.clear()
    w.step_limit=100000
    user=w.new(20,USERS[who])
    try:
        result=w.call(call,(w.B,target,user,w.S,ev,reason))&255
        assert not failure and result in (0,1)
    except Unwind:
        assert pads_seen and failure
        result=failure
    assert flip is None or flipped
    if flip is None:
        assert entry_pending is None and entries
        if len(entries)==2: assert entries[1][1]==1
    if w.owned_queue is not None:
        assert w.owned_queue not in w.live, ('level queue allocation leak',case)
    for p in owned_buffers:
        assert p not in w.live, ('core allocation leak',case,p)
    after=[values('result',result),*trace,*events(w,ev,spot),*state(w)]
    if case in ('bid','ask','head','middle','tail','partial','reuse','client_new','client_old','expired'):
        # Reuse independent structural checks including the full free list and
        # the bijection between slot ownership and the two client indexes.
        w.state()
        if spot and case in ('bid','ask','reuse'):
            assert all(int(line.split()[4])==0 for line in w.balances())
    result_text='\n'.join([*before,'expected',*after,'end'])+'\n'
    record=dict(case=case,market='spot' if spot else 'perp',result=result,
        followed=len(w.real.hit),steps=w.steps,dispatch=dispatch,unwind=pads_seen,owner_entries=entries,
        freed_core_buffers=len(owned_buffers),freed_queue_buffers=int(w.owned_queue is not None),stubbed=dict(sorted(w.stubbed.items())),
        balance=w.balances() if spot else None,sha256=hashlib.sha256(result_text.encode()).hexdigest())
    return result_text,record,set(w.seen),edges,set(w.real.hit)

def controls(image,pads,witnesses):
    """Invert one taken-or-fallthrough decision at its first dynamic visit.
    A projected output difference and an interpreter rejection are separate.
    Keep no-effect and unobserved sites in the denominator.
    """
    rows={}
    for lo,(end,_) in EXTENTS.items():
        for i in x.decode_range(image,lo,end):
            if i.op!='jcc':
                continue
            j=1 if i.data[0]==15 else 0
            assert (0x80<=i.data[j]<0x90 if j else 0x70<=i.data[j]<0x80)
            assert i.cc==i.data[j]&15
            row=rows[hex(i.va)]=dict(original=i.data.hex(),inverted=hex(i.data[j]^1),status='unobserved')
            if i.va not in witnesses: continue
            spot,case,reference=witnesses[i.va]
            row.update(market='spot' if spot else 'perp',case=case)
            try:
                _,rec,_,_,_=replay(image,pads,spot,case,i.va)
            except (x.Halt,x.EvidenceError,ValueError,AssertionError,KeyError,IndexError,ZeroDivisionError) as e:
                assert i.va in image.initial[spot][0].seen
                row.update(status='rejected',fault=type(e).__name__)
            else:
                row.update(status='unchanged' if rec['sha256']==reference else 'different',sha256=rec['sha256'])
    return rows

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--capture',action='store_true')
    parser.add_argument('--controls',action='store_true')
    parser.add_argument('--cases',nargs='+')
    parser.add_argument('--debug',action='store_true')
    args=parser.parse_args()
    image=x.load_image(expected=SHA)
    pads=landing(image)
    witnesses={}
    rows,records,seen,edges,followed=[],[],set(),set(),set()
    for spot in (False,True):
        for case in args.cases or (CASES+([] if spot else ['bad_group','bad_group_miss','trigger_bad_group'])):
            try:
                raw,rec,ips,calls,hit=replay(image,pads,spot,case)
            except Exception as error:
                print('FAILED',spot,case,repr(error),flush=True)
                if args.debug:
                    import traceback
                    traceback.print_exc()
                    continue
                raise
            if args.cases: print(raw,flush=True)
            rows.append(raw)
            records.append(rec)
            for ip in ips:
                witnesses.setdefault(ip,(spot,case,rec['sha256']))
            seen.update(ips)
            edges.update(calls)
            followed.update(hit)
            if args.debug: print(spot,case,rec['result'],rec['steps'],flush=True)
    if args.cases: return
    log=dict(target=SHA,records=records,helpers=[hex(a) for a in sorted(followed)],
        observed_calls={hex(a):hex(b) for a,b in sorted(edges)},
        instruction_coverage={hex(a):[hex(ip) for ip in sorted(seen) if a<=ip<end]
            for a,(end,_) in EXTENTS.items()})
    files={'vectors.txt':''.join(rows),'execution.json':json.dumps(log,sort_keys=True,indent=1)+'\n'}
    if args.controls:
        checks=controls(image,pads,witnesses)
        files['controls.json']=json.dumps(checks,sort_keys=True,indent=1)+'\n'
        print('Single-visit branch inversions',{s:sum(v['status']==s for v in checks.values()) for s in ('unobserved','rejected','different','unchanged')})
    for name,text in files.items():
        if args.capture and not args.debug: (HERE/name).write_text(text)
        elif not args.debug: assert (HERE/name).read_text()==text,name
    for market in ('perp','spot'):
        first=[r['owner_entries'][0][1] for r in records if r['market']==market]
        second=[r['owner_entries'][1][1] for r in records if r['market']==market and len(r['owner_entries'])==2]
        print(market,'owner entries (occupied/total)',sum(first),len(first),sum(second),len(second))
    print('Finalizers',len(rows),'cases',sum(rec['steps'] for rec in records),'instructions',
          len(followed),'helper entries',len(edges),'distinct callsites')
    print('Observed instructions',{k:len(v) for k,v in log['instruction_coverage'].items()})

if __name__=='__main__':
    main()
