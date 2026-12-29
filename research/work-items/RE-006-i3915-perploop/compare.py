"""RE-006 #3915. Compare independently compiled perpetual_insert with both
#115 FDEs in the repository's offline interpreter. Never execute either ELF."""
from pathlib import Path
import argparse
import collections
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit('disabled Python assertions')
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-006-node115-whole-match-call'))
import replay as r
import scenarios
for part in ('trigger-activation','trigger-modify','trailing-activation','modify-whole-call'):
    sys.path.insert(0,str(HERE.parent/('RE-006-i3915-'+part)))
import replay_trailing as trailing
import replay_activate
import trigger_scenarios, activation_scenarios, modify_scenarios, trailing_scenarios
import verify as previous
from replay import x, require
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENGINES=[0x5901dd0,0x5909b30]
PLACEMENTS=[0x58fc770,0x5900070]
CALLERS=[{0x58fcdce:0x58fc770,0x58f3542:0x58f1c20,0x58f4ff2:0x58f4c70,0x58f57d2:0x58f5450},
         {0x59006ce:0x5900070,0x58f1072:0x58ef750,0x58f53e2:0x58f5060,0x58f5bc2:0x58f5840}]
MIDPOINT=[(0x58f4c70,0x58f5450),(0x58f5060,0x58f5840)]
NONE=1<<63

LENGTH=16153
BASE=0x8000000
SAME={
    'alloc':0x6355830,'free':0x635de30,'alloc_failure':0x141e264,
    'drop_reason':0x44e0810,'drop_core':0x5957f70,'drop_sweep':0x5949730,
    'drop_step':0x5948250,'clone_builder_rows':0x5b45a00,
    'grow_removals':0x59624d0,'grow_cancels':0x5962770,'grow_fills':0x43bc910,
    'grow_ids':0x43bbcd0,'grow_deferred':0x5962380,'grow_events':0x59630a0,
    'account_check':0x4488820,'top_prices':0x50eb690,'display_prices':0x50e9be0,
    'level_tree_next':0x5138500,'trigger_tree_next':0x513dd30,
    'position':0x44895f0,'tick_size':0x5a01110,'close_exemption':0x44881b0,
    'order_check':0x44868f0,'level_iter':0x4da39a0,'level_next':0x4e199f0,
    'select_market':0x5b00ee0,'price_allowed':0x4488e00,
    'user_lookup':0x4ef4480,'select_dex':0x446b2f0,
    'apply_fill':0x44859a0,'resize':0x5192060,'sign_changes':0x50ebc20,
    'insert_user':0x51d3200,'deferred_entry':0x4dcc420,'deferred_get':0x4da66e0,
    'release_prior':0x58e6960,'removal_set':0x5345a40,'drop_removal_set':0x5242320,
    'reserve':0x44875a0,'link_rest':0x5911890,'record_oid':0x4eeed90,
    'record_client':0x434ddd0,'user_entry':0x4dc5eb0,'user_get':0x4da81b0,
    'record_slot':0x51d1b00,'push_reduce':0x57f2830,
    'describe':0x58eb9d0,'find_oid':0x4ef4010,'search_ring':0x57f3ce0,
    'find_level':0x4de3c00,'drop_user_set':0x5242510,
    'log_overflow':0x4524e40,'missing':0x1680c10,'bounds':0x1680cbf,
    'assertion':0x1680e60,'failed_expect':0x1680c30,'_Unwind_Resume':0x63f0a50,
    'panic_in_cleanup':0x1680cab,'memcpy':0x64df508,
}
PAIRED={
    'step':(0x5911dd0,0x5912740), 'retry_account':(0x5588d90,0x5588f30),
    'release_links':(0x58f6080,0x58f5c30), 'finish_maker':(0x58e2a80,0x58e36c0),
    'cancel':(0x58e0280,0x58e0fa0), 'capacity_check':(0x5495210,0x5495680),
    'increment_open':(0x5919660,0x5919540), 'asset_info':(0x55e93a0,0x55e9310),
    'filter_reduce':(0x5b7f350,0x5b8a3a0),
}
DATA={
    'NO_HEAD':0x64b6570,'BAD_SLOT':0x64b6588,'BAD_INDEX':0x649e918,
    'NO_PARENT':0x64a3718,'BAD_PRICE':0x64a3508,'PRICE_ERROR':0x91f9eb,
    'PRICE_FMT':0x64a35e0,'DEX_READ':0x648b990,'DEX_WRITE':0x648b9a8,
    'DEX_ERROR':0x7d3212,'DEX_FMT':0x648c5f8,'ZERO_SIZE':0x64b65b8,
    'ZERO_SIZE_TEXT':0x937ff2,'SIZE_SUB':0x64b64f8,'SIZE_ADD':0x64b64b0,
    'REST_SUB':0x64b0af8,'QUEUE_ADD':0x64b0ae0,
}

def helpers(wide):
    return {**SAME, **{name:pair[wide] for name,pair in PAIRED.items()}}

def digest(b):
    return hashlib.sha256(b).hexdigest()

def run(args):
    return subprocess.check_output(args,cwd=ROOT,text=True)

class Rebuild:
    def __init__(self,image,directory,wide,personality,source=HERE/'engine.rs'):
        self.wide=wide
        obj=directory/'engine.o'
        elf=directory/'engine.elf'
        flags=['rustc','--edition=2021','--crate-type=lib','-C','opt-level=3',
               '-C','panic=unwind','-C','codegen-units=1','--emit=obj']
        if wide:
            flags+=['--cfg','wide']
        src=os.path.relpath(source,ROOT)
        run(flags+['-o',obj,src])
        with obj.open('rb') as stream:
            obj_elf=ELFFile(stream)
            section=obj_elf.get_section_by_name('.text.perpetual_insert')
            relocation=obj_elf.get_section_by_name('.rela.text.perpetual_insert')
            symbols=obj_elf.get_section_by_name('.symtab')
            self.relocations=[]
            self.unlinked=section.data()
            for row in relocation.iter_relocations():
                sym=symbols.get_symbol(row['r_info_sym'])
                name=sym.name or obj_elf.get_section(sym['st_shndx']).name
                self.relocations.append((row['r_offset'],row['r_info_type'],row['r_addend'],name))
        lookup={**helpers(wide),**DATA,'rust_eh_personality':personality}
        required=[line.split()[-1] for line in run(['nm','-u',obj]).splitlines()]
        symbols={sym:lookup['panic_in_cleanup' if sym.endswith('panic_in_cleanup') else sym]
                 for sym in required}
        run(['ld','--no-relax','-Ttext',hex(BASE),'-e','perpetual_insert',
             *[f'--defsym={sym}={va:#x}' for sym,va in symbols.items()],'-o',elf,obj])
        elf.chmod(0o600)
        with elf.open('rb') as f:
            exe=ELFFile(f)
            sym=exe.get_section_by_name('.symtab').get_symbol_by_name('perpetual_insert')[0]
            self.start=sym['st_value']
            self.stop=self.start+sym['st_size']
            self.regions=[(s['p_vaddr'],s['p_vaddr']+s['p_filesz'],s.data())
                          for s in exe.iter_segments() if s['p_type']=='PT_LOAD']
            require(self.start==BASE and self.stop>self.start,'standalone entry')
            require(all(low>=0x7000000 and high<0x9000000 for low,high,_ in self.regions),'mapping')
            self.body=self.read(self.start,sym['st_size'])
            self.code=self.body+b'\0'*16
            require(len(self.unlinked)==len(self.body),'object versus linked symbol')
            for off,kind,add,name in self.relocations:
                require(0<=off<=len(self.body)-4 and kind in (2,4,9,41,42),'ordinary text RELA')
            self.meta={'entry':hex(self.start),'bytes':len(self.body),'body':digest(self.body),
                       'object':digest(obj.read_bytes()),'linked':digest(elf.read_bytes()),
                       'unlinked':digest(self.unlinked),'rela':self.relocations}
    def read(self,va,n):
        for low,high,data in self.regions:
            if low<=va and va+n<=high: return data[va-low:va-low+n]
        raise x.Halt(f'unmapped source data {va:#x}')

def run_kind(source,wide):
    class Engine(trailing.TrailingWorld):
        SHIFT=0xb70 if wide else 0
        ENTRY=PLACEMENTS[wide]
        CANCEL_ENTRY=PAIRED['cancel'][wide]
        def __init__(self,image,patches=None):
            super().__init__(image,patches)
            self.visited=collections.Counter()
            self.stack=[]
            self.records=[]
            self.calls_seen=collections.Counter()
            self.orders=[]
            self.extras=[]
            self.finish={}
            self.used=set()
            self.returns=[]
            self.mids=[]
            self.test_trailing=False
            self.gap=None
            self.last=None
            self.trace=[]
            self.direct={va:name for name,va in helpers(wide).items()}
            self.source=source
            self.cleanup=getattr(source,'cleanup',{})
            if self.cleanup:
                self.real.ends=dict(self.real.ends)
                for body in self.cleanup.values():
                    self.real.ends.update(body.ends)
            self.replaced=collections.Counter()
            self.step_displacements=collections.Counter()
            self.memory_ops=[]
            self.entry=ENGINES[wide]
            self.start=source.start if source else self.entry
            self.stop=source.stop if source else self.start+LENGTH
            self.edges=set()
            self.calls[SAME['memcpy']]=self.copy
            read=self.memory.bytes_at
            def overlay(va,n):
                if self.gap is not None:
                    lo,hi=self.gap
                    if va<hi and va+n>lo:
                        require(n==8 and va-lo in (0x3b0,0x478,0x540,0x6d0,0x9f0),
                                f'gap read at {self.last:#x}, offset {va-lo:#x}')
                if source and 0x7000000<=va<0x9000000:
                    for body in self.cleanup.values():
                        if any(lo<=va and va+n<=hi for lo,hi,_ in body.regions):
                            return body.read(va,n)
                    return source.read(va,n)
                return read(va,n)
            self.memory.bytes_at=overlay
        def alloc(self,c):
            super().alloc(c)
            self.memory_ops.append(('alloc',c.regs[x.RAX],c.regs[x.RDI]))
        def free(self,c):
            self.memory_ops.append(('free',c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX]&0xffffffff))
            super().free(c)
        def realloc(self,c):
            super().realloc(c)
            self.memory_ops.append(('realloc',c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RAX]))
        def build(self,users,**options):
            self.gap=None
            r.World.build(self,users,**options)
            self.tail_exceptions=[]
            self.builder=None
            self.trigger_nodes={}
            self.tags=[]
            self.index_map(self.S+self.field(0x9b0))
            dex=self.zero(0x200); self.words(dex,1,self.B,1)
            self.words(self.S+self.field(0x3ac0),1,dex,1)
            self.words(self.S+self.field(0x4220),x.to_bits(0.25))
            self.words(self.S+self.field(0xa60),1000)
            if wide:
                lo=self.S+0x7c0
                self.memory.put_bytes(lo,b'\xa5'*0xb70)
                for off in (0x3b0,0x478,0x540,0x6d0,0x9f0):
                    self.words(lo+off,NONE)
                self.gap=(lo,lo+0xb70)
        def call(self,entry,args):
            if wide:
                entry={0x555d440:0x555f0d0,0x58f1c20:0x58ef750,
                       0x5569000:0x5568a80}.get(entry,entry)
            if entry==self.ENTRY and self.builder is not None:
                count=self.builder
                buf=self.zero(count*32) if count else 8
                if count:
                    self.live[buf]=count*32
                for i in range(count):
                    self.memory.put_bytes(buf+i*32+8,bytes([i+1])*20)
                self.words(args[4]+0x18,count,buf,count,0)
                self.memory.put_bytes(args[4]+0x38,r.USERS['C'])
            return super().call(entry,args)
        def description(self,d,closed):
            # The inherited projection handles the empty child vector.
            # Extract its nonempty form separately and restore the length
            # before resuming either caller.
            n=self.q(d+0x40)
            if not n:
                return super().description(d,closed)
            require(n<=self.q(d+0x30) and n<1024,'child vector shape')
            ids=[self.q(self.q(d+0x38)+8*i) for i in range(n)]
            self.words(d+0x40,0)
            try:
                line=super().description(d,closed)
            finally:
                self.words(d+0x40,n)
            return line+' children '+','.join(map(str,ids))

        def stored_rows(self):
            # The tree iterator at 0x513dd30 returns key and value
            # separately. Expose contiguous scratch copies for the existing
            # read-only trigger decoder. A fixed scratch slot per OID avoids
            # growth when projecting the same state more than once.
            index=self.B+0xe8
            if not any(self.q(a+0x38)==NONE for a in self.ring_rows(index,0x70)):
                return super().stored_rows()
            rows=[]
            for a in self.ring_rows(index,0x70):
                who=self.b(a,20)
                m=a+0x38
                if self.q(m)!=NONE:
                    rows.extend((who,p) for p in self.ring_rows(m,0xe0))
                    continue
                keys=[]
                def walk(node,height):
                    n=self.u(node+0x9aa,2)
                    require(n<=11,'trigger tree width')
                    for j in range(n):
                        if height:
                            walk(self.q(node+0x9b0+8*j),height-1)
                        oid=self.q(node+8+8*j)
                        if oid not in self.trigger_nodes:
                            self.trigger_nodes[oid]=self.zero(0xe0)
                        scratch=self.trigger_nodes[oid]
                        self.words(scratch,oid)
                        self.memory.copy(scratch+8,node+0x60+j*0xd8,0xd8)
                        rows.append((who,scratch))
                        keys.append(oid)
                    if height:
                        walk(self.q(node+0x9b0+8*n),height-1)
                if self.q(m+8):
                    walk(self.q(m+8),self.q(m+16))
                require(len(keys)==self.q(m+24) and keys==sorted(set(keys)),'trigger inventory')
            return rows
        def state(self):
            if self.test_trailing:
                return super().state()
            return replay_activate.ActivateWorld.state(self)
        def summary(self,out):
            tag=self.q(out)
            if tag==NONE:
                reason=self.q(out+8)
                details={NONE+1:8,NONE+6:16}.get(reason,0)
                return ('error',hex(reason),self.b(out+16,details).hex())
            require(tag<NONE,'engine reply')
            raw=[self.q(out+8)+0x278*i for i in range(self.q(out+16))]
            details=[]
            for a in raw:
                details.append((self.fill_line(a), self.q(a+0x248)))
            cloid=self.b(out+0x41,16).hex() if self.u(out+0x40,1) else '-'
            return ('ok',tag,details,self.cancelled(out),self.q(out+0x38),cloid,self.u(out+0x51,1))
        def midpoint(self,name,mode,side,lots):
            out=self.zero(0x58)
            event=self.zero(24); self.words(event,0,8,0)
            user=self.new(20,r.USERS[name])
            self.call(MIDPOINT[wide][mode],(out,self.B,user,side,lots,self.S,event))
            rows,tags=self.events(event)
            return ['midpoint '+str(self.summary(out))]+rows+self.state()
        def transact(self,op):
            kind,*args=op.split()
            if kind=='mid':
                return self.midpoint(args[0],*map(int,args[1:]))
            if kind=='cash':
                addr=r.USERS[args[0]]
                row=next(a for a in self.index_rows(self.CH+0x60,0x98) if self.b(a+0x80,20)==addr)
                self.words(row+0x48,int(args[1])); return []
            if kind=='position':
                # Deliberate consistency disturbance: change the live position
                # but leave an already admitted reduce-only maker untouched.
                addr=r.USERS[args[0]]
                row=next(a for a in self.index_rows(self.CH+0x60,0x98) if self.b(a+0x80,20)==addr)
                pos,=self.ring_rows(row,72)
                self.words(pos+0x18,int(args[1]))
                return []
            if kind=='mode':
                addr=r.USERS[args[0]]
                row=next(a for a in self.index_rows(self.S+self.field(0x968),0x60) if self.b(a+0x48,20)==addr)
                self.memory.write(row+0x44,1,int(args[1])); return []
            if kind=='flag':
                self.memory.write(self.S+self.field(int(args[0],0)),1,int(args[1]));return []
            if kind=='asset':
                asset=int(args[0])
                require(asset in (1,10000,10001),'synthetic asset')
                if asset//10000:
                    CH=self.zero(0xa20)
                    self.memory.copy(CH,self.CH,0x510)
                    self.memory.copy(CH+0x510,self.CH,0x510)
                    self.words(self.S+self.field(0x7c0),2,CH,2)
                    self.CH=CH+0x510
                    self.words(self.CH+0x50,1)
                if asset%10000:
                    for off,stride in ((0,32),(0x148,96)):
                        rows=self.zero(2*stride)
                        for i in (0,1):
                            self.memory.copy(rows+i*stride,self.q(self.CH+off+8),stride)
                        self.words(self.CH+off,2,rows,2)
                self.words(self.B+0x110,asset)
                return []
            if kind=='next_oid':
                self.words(self.S+0x38,int(args[0]));return []
            if kind=='mark':
                # Set both price words as in the original fixture. Existing
                # makers survive until a new taker reaches their price.
                px=int(args[0])
                table=self.q(self.CH+0x150)
                self.words(table,px)
                self.words(table+32,px)
                return []
            if kind=='ioc_asset':
                # The activation caller derives its own TIF. Exercise the
                # u64 set lookup in 0x44883f0, not a patched order request.
                key=self.q(self.B+0x110)
                self.call(SAME['record_slot'],(self.CH+0x3d0,key))
                require(self.q(self.CH+0x3e0)==1,'activation asset set')
                return []
            if kind=='children':
                addr=r.USERS[args[0]]
                row,=[p for owner,p in self.stored_rows() if owner==addr and self.q(p)==int(args[1])]
                require(self.q(row+0x40)==0,'empty trigger children')
                children=[int(v) for v in args[2:]]
                buf=self.zero(len(children)*8)
                self.live[buf]=8*len(children)
                self.words(buf,*children)
                self.words(row+0x40,len(children),buf,len(children))
                return []
            if kind=='builder':
                self.builder=None if args[0]=='-' else int(args[0])
                return []
            if kind=='halt_tree':
                at=self.CH+0x4c8
                for i in range(1,24):
                    self.call(SAME['record_slot'],(at,i))
                if args[0]=='include':
                    self.call(SAME['record_slot'],(at,0))
                require(self.q(at+8)>0,'halted tree height')
                return []
            if kind=='halt':
                # Leaf form of the u64 BTreeSet consulted by insertion.
                node=self.zero(0x68)
                self.words(node+8,self.q(self.B+0x110))
                self.memory.write(node+0x62,2,1)
                self.words(self.CH+0x4c8,node,0,1)
                return []
            if self.test_trailing:
                return super().transact(op)
            return replay_activate.ActivateWorld.transact(self,op)
        def read_code(self,va,n):
            if self.source and self.start<=va<self.stop:
                i=va-self.start
                return self.source.code[i:i+n]
            for body in self.cleanup.values():
                if body.low<=va<body.high:
                    i=va-body.low
                    return body.code[i:i+n]
            return super().read_code(va,n)
        def order_fields(self,a):
            return (self.q(a+0xf0),self.name(self.b(a+0xf8,20)),self.q(a+0xe0),
                    self.q(a+0xe8),self.u(a+0xc0,1),self.u(a+0xd2,1),self.q(a+0xb0),
                    self.u(a+0x10c,1),self.u(a+0x10d,1))

        def fill_fields(self,a):
            return (self.fill_line(a),self.q(a+0x248))

        def quote_fields(self,a):
            # Fee words +0xb0 are outputs of apply_fill. The quote alone
            # leaves old stack values there. Keep both owners and sizes.
            sides=tuple((self.name(self.b(z+0xf8,20)),self.q(z+0xf0),self.s(z+8))
                        for z in (a,a+0x120))
            return (sides,self.q(a+0x240),self.q(a+0x248),self.q(a+0x250),
                    self.q(a+0x258),self.b(a+0x268,13).hex())

        def capture(self,name,after):
            user=lambda a:self.name(self.b(a,20))
            a,b,c,d,e,f=(self.regs[j] for j in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            q=self.q
            if name=='drop_step':
                base=self.memory.stack_base
                require(base<=a and a+0x2a8<=base+len(self.memory.stack),'stack-resident old step')
                self.step_displacements[a-self.regs[x.RSP]]+=1
            if not self.source:
                site=self.last-(self.entry-ENGINES[0])
                if site in (0x5902f5b,0x590306b,0x5903073):
                    require(a==self.regs[x.RSP]+(0x300 if site==0x590306b else 0x7b0),
                            'original step storage')
                if site==0x5903088:
                    require(name=='memcpy' and a==self.regs[x.RSP]+0x7b0 and
                            b==self.regs[x.RSP]+0x300 and c==0x2a8,'replace old step')
            if name in ('step','apply_fill','tick_size','position','close_exemption','price_allowed','account_check','order_check','reserve','capacity_check'):
                require(after not in self.finish,'nested engine calls')
                self.finish[after]=(name,c if name=='apply_fill' else a)
            if name=='step':
                priority=self.u(e+0x48,4)
                return (b,self.order_fields(c),user(e+0x60),q(e+0x58),self.u(e+0x74,1),
                        q(e+0x50),priority,self.u(e+0x4c,4) if priority else '-',f)
            if name=='apply_fill':
                return (a-self.CH,b&255,self.quote_fields(c),d-self.F)
            if name=='resize':
                return (self.order_fields(a),b,c,e-self.B,int(f!=0))
            if name=='sign_changes':
                return (b==c,self.fill_fields(c))
            if name=='tick_size':
                return (a-self.CH,b,c)
            if name=='position':
                return (a-self.CH,user(b),c)
            if name=='close_exemption':
                return (a-self.CH,user(b),c,d,e&255)
            if name=='account_check':
                return (b-self.CH,user(c),d,e&255,f&255)
            if name=='order_check':
                return (b-self.CH,self.b(c,49).hex())
            if name=='reserve':
                return (b-self.CH,c,self.b(d,46).hex())
            if name=='price_allowed':
                return (a-self.CH,b&255,c,d&255,e,self.b(f,12).hex())
            if name=='retry_account':
                return (user(b),c,d,e,q(f),self.u(self.regs[x.RSP],1))
            if name=='link_rest':
                return (self.order_fields(b),self.b(c,12).hex(),hex(self.xmm[0]&r.M))
            if name=='finish_maker':
                return (b,user(c),f&255)
            if name=='cancel':
                return (c,user(b),f&255)
            if name in ('release_prior','release_links'):
                return (user(b),c)
            if name in ('insert_user','user_lookup','record_client','user_entry','deferred_entry'):
                if name=='record_client':
                    return (user(b),c,self.b(d,16).hex())
                return (user(c if name in ('user_entry','deferred_entry') else b),)
            if name=='record_oid':
                return (c,d)
            if name in ('push_reduce','record_slot','select_dex','find_oid','asset_info'):
                return (b,)
            if name=='increment_open':
                return (user(a),b)
            return None

        def returned(self,name,a):
            if name=='step':
                asset=self.q(self.B+0x110)
                fill=None if self.q(a)==2 else self.quote_fields(a)
                return (self.u(a+0x2a0,1),self.q(a+0x298),hex(self.q(a+0x278)),asset,fill)
            if name=='apply_fill':
                return self.fill_fields(a)
            if name in ('tick_size','position'):
                return self.regs[x.RAX]
            if name in ('close_exemption','price_allowed'):
                return self.regs[x.RAX]&255
            return hex(self.q(a))

        def step(self,row):
            pc=row.va
            self.last=pc
            if self.finish and pc in self.finish:
                name,addr=self.finish.pop(pc)
                self.returns.append((name,self.returned(name,addr)))
            if pc==0x63efe40:
                self.mids.append(hex(self.xmm[0]&r.M))
            if self.start<=pc<self.stop:
                self.visited[pc]+=1
                if row.op in ('call','calli'):
                    target=row.target if row.op=='call' else self.get(row.a,8)
                    name=self.direct.get(target)
                    if name is None: raise x.Halt(f'unmapped call {pc:#x} -> {target:#x}')
                    self.trace.append(name)
                    self.used.add(pc)
                    value=self.capture(name,row.next)
                    if value is not None: self.extras.append((name,value))
            try:
                new=super().step(row)
            except Exception:
                print('halt',hex(pc),self.trace[-12:])
                raise
            if self.cleanup and self.start<=pc<self.stop and new in self.cleanup:
                require(row.op in ('call','calli'),'cleanup caller')
                self.replaced[new]+=1
                return self.cleanup[new].start
            if new==self.entry:
                require(pc in CALLERS[wide],f'unexpected insert caller {pc:#x}')
                self.calls_seen[pc]+=1
                req=self.regs[x.RDX]
                self.orders.append((hex(pc),self.q(req),self.q(req+8) if self.q(req) else '-',
                                    self.q(req+0x90),self.q(req+0x98),self.u(req+0xa0,1),
                                    self.u(req+0xb2,1),self.q(req+0xb8),self.u(req+0xdc,1),
                                    self.regs[x.RCX]&0xffffffff,
                                    self.regs[x.R8]&0xffffffff if self.regs[x.RCX]&0xffffffff else '-',
                                    self.name(self.b(req+0xc8,20)),
                                    [self.q(self.q(req+0x38)+8*i) for i in range(self.q(req+0x40))],
                                    self.q(req+0x68) if self.q(req+0x58)!=NONE else '-',
                                    self.b(req+0xa2,16).hex() if self.u(req+0xa1,1) else '-'))
                self.stack.append((self.regs[x.RDI],self.q(self.regs[x.RSP]+8)))
                return self.start
            if self.start<=pc<self.stop and row.op=='ret':
                require(not self.finish,'unconsumed helper result')
                out,ev=self.stack.pop()
                payload=self.summary(out)
                events,tags=self.events(ev)
                self.records.append((payload,tags,events))
            if self.start<=pc<self.stop and row.op in ('jcc','jmpi'):
                self.edges.add((pc,new))
            return new
    return Engine

class Reset:
    """Restore the pre-build memory image. Preserve only the decode cache
    within one immutable source/target pairing. Separate memory per pairing."""
    def __init__(self,w):
        self.w=w
        self.initial=bytes(w.memory.heap)
        self.top=w.top
        self.xmm=list(w.xmm)

    def __call__(self,image,patches=None):
        w=self.w
        require(image is w.image and not patches,'prebuilt world')
        w.memory.heap[:]=self.initial
        w.memory.stack[:]=w.memory.fresh[0]
        w.memory.data[:]=w.memory.first
        w.memory.touched.clear()
        w.xmm[:]=self.xmm
        w.cf=w.zf=w.sf=w.of=w.pf=False
        w.unsupported_flags.clear()
        w.top=self.top
        w.steps=0
        for state in (w.logs,w.live,w.stubbed,w.real.hit,w.seen,w.trace,w.edges,w.visited,w.stack,w.records,w.calls_seen,w.orders,w.extras,w.finish,w.used,w.returns,w.mids,w.replaced,w.memory_ops,w.step_displacements):
            state.clear()
        return w


def extra_cases():
    p=scenarios.p
    s=activation_scenarios.s
    for lots in (850,900,1100):
        # Three maker OIDs precede the prior OID. On exact exhaustion
        # adding that prior OID twice crosses the four-entry capacity.
        yield f'ioc_prior_{lots}',"AB",([p('B',1,50000,5000),p('A',0,50000,5000)]+
            [p('B',0,50000,300)]*3+[s('A',1,49980,lots,49000,0,0,1),
                                   'clock 40 0','ioc_asset','activate A 105'])
    yield 'ioc_no_position',"AB",[p('B',0,49990,300),s('A',1,49980,300,49000),
                                  'clock 40 0','ioc_asset','activate A 101']
    for ref,cash in ((49970,0),(49990,820000)):
        yield f'reserve_{cash}',"AB",[p('B',0,ref,300),s('A',1,49980,1000,49000),
                                     'clock 40 0',f'cash A {cash}','activate A 101']
    for mode in ('direct','limit','market'):
        last=[p('A',0,57000,800)] if mode=='direct' else [
            s('A',0,57000,800,51000,int(mode=='market'),1),'clock 40 0','activate A 102']
        yield 'band_'+mode,"ABC",[p('B',1,49000,300),p('C',1,56000,300),'mark 47500',*last]
    for who in 'XY':
        yield 'minimum_'+who,"A"+who,[p(who,1,50000,5),p('A',0,50000,5)]
    yield 'priority_closed',"A",[p('A',1,50000,500,0,0,'-',2)]
    yield 'effective_overflow',"AB",[p('A',0,50000,500),p('B',1,1,2**56)]
    yield 'mode2',"AB",[p('A',1,50000,600),'mode A 2','cash A 100',p('B',0,50000,600,1)]
    yield 'two_deficient',"AB",[p('A',1,50000,600),p('A',1,50000,600),'mode A 3',
                                'cash A 100',p('B',0,50000,600,1)]
    yield 'two_stale',"ABC",[p('A',1,50000,1200),p('B',0,50000,1200),
                              p('B',1,50001,400,2,1),p('B',1,50001,400,2,1),
                              'position B 0',p('C',0,50001,500,1)]
    yield 'builder_no_cash',"ABC",[p('B',0,49990,300),'builder 1','cash A 0',p('A',1,49980,1000)]
    for lots,cash in ((1,100000000),(300,100000000),(1000,0)):
        yield f'child_{lots}',"AB",[p('B',0,49990,300),s('A',1,49980,lots,49000),
                                  s('A',1,49980,300,48000),'clock 40 0',
                                  'children A 101 102',f'cash A {cash}','activate A 101']
    for mode in [0,1]:
        for side in [0,1]:
            yield f'mid{mode}_{side}',"ABC",[
                f'mid A {mode} {side} 500',p('B',side,50000,1000),
                p('A',1-side,50000,1000),p('C',1,50001,700),p('B',0,49999,800),
                f'mid A {mode} {side} 400',f'mid A {mode} {side} 900']
    for mode in [0,1]:
        for side in [0,1]:
            yield f'tie{mode}_{side}',"ABC",[
                p('B',side,50000,1000),p('A',1-side,50000,1000),
                p('C',1,50051,700),p('B',0,50049,800),f'mid A {mode} {side} 400']
    for asset in (1,10000,10001):
        yield f'asset{asset}',"ABC",[f'asset {asset}',p('A',1,50001,500),p('B',0,50001,200),
                                    p('B',0,50001,500),p('C',1,50001,200)]
    for remaining in (0,200,-50):
        yield f'stale_{remaining}',"ABC",[p("A",1,50000,500),p("B",0,50000,500),
                    p("B",1,50001,500,2,1),f'position B {remaining}',p("C",0,50001,500,1)]
    yield 'saturate',"AB",['next_oid 18446744073709551615',p("A",1,50000,600)]
    users="ABCDEFGHIJKLM"
    yield "many",users,[p(u,1,50000,400) for u in users[:-1]]+[p('M',0,50000,4800)]
    for mode in (3,4):
        yield f'no_retry{mode}',"ABC",[p("A",1,50000,600),f"mode A {mode}","cash A 100",
                     f"flag {0x7bc-mode} 1",p("B",0,50000,600,1)]
        yield f'partial_retry{mode}',"ABC",[p("A",1,50000,600),f"mode A {mode}","cash A 500000",p("B",0,50000,600,1)]
    yield 'ticks',"AB",[p('A',0,px,500) for px in (99999,100000,100001,999999,1000000,1000010,9999999,10000000,
                 10**8+10000,2**32+1,10**15-1,10**15,10**15+1)]
    yield 'child_order','ABC',[p('B',0,49990,300),s('A',1,49980,1000,49000),
                               s('A',1,49980,300,48000),'clock 40 0','children A 101 102','activate A 101']
    yield 'builder_ioc','ABC',['builder 2',p('A',1,50000,400),'builder 1',p('B',0,50000,500,1)]
    yield 'builder_refusal','ABC',['builder 2',p('A',1,50000,400),'builder 1',p('A',0,50000,600,1)]
    yield 'halt_tree',"AB",['halt_tree miss',p('A',0,50000,500),'halt_tree include',p('B',1,50000,500)]
    yield 'many_flips',users,([p(u,1,50000,400) for u in users[:-1]]+
               [p('M',0,50000,4800)]+[p(u,0,50000,800) for u in users[:-1]]+
               [p('M',1,50000,9600)])
    yield 'builder_clone','ABC',['builder 0',p('A',0,50000,10),'builder 2',p('B',0,50000,10),
                                 p('A',1,50000,500),'builder -','cancel A 100']
    yield 'builder_fill','ABC',['builder 2',p('A',1,50000,400),'builder 1',p('B',0,50000,500)]
    yield 'level_tree','ABC',([p('A',1,50000,2000),p('B',0,50000,2000),
                              p('B',1,50001,2000,2,1)]+[p('C',1,50002+i,300) for i in range(65)]+
                              [p('A',0,49999,1000),p('B',1,49999,1000,1),p('A',0,50001,400,1)])
    yield 'trigger_tree','ABC',([p('A',1,50000,500),p('B',0,50000,500)]+
                              [s('B',1,50030,300,49000+i,0,0,1) for i in range(66)]+
                              [p('A',0,50000,1000),p('B',1,50000,1000)])
    yield 'halt',"AB",['halt',p('A',0,50000,500)]
    yield 'phase_flags',"AB+",[p('A',1,50000,500,0,1,'-',4),p('A',0,50000,500,3,0,'-',2)]
    yield 'queue_flip',"ABC",[p('A',1,50000,400),p('B',0,50000,400),
                                s('B',1,50000,300,49000,0,0,1),s('A',0,50000,300,51000,1,0,1),
                                s('B',0,50000,300,51000,1,0,1),s('B',1,50000,300,49000,0,0,0),
                                p('A',0,50000,900),p('B',1,50000,900)]
    for mode in [3,4]:
        yield f'retry{mode}',"ABC",[p("A",1,50000,600),f"mode A {mode}","cash A 100",p("B",0,50000,600,1)]
    yield 'trim_cap',"AB",[p("A",1,51000,600),"opened A 10000000",p("A",1,51001,600)]
    yield 'post_cap',"AB",[p("B",0,49000,600),p("A",1,51000,600),"opened B 10000000",p("B",0,51000,900)]
    yield 'strict',"ABC",[p("A",1,50000,300),p("B",1,50000,300),"cash C 750000",p("C",0,50000,600)]
    yield 'overflow',"AB",[p("A",1,999999999999999,2**63-1),p("B",0,50000,2**63-1)]

def suites():
    return [('extra',extra_cases),('activation',activation_scenarios.all_scenarios),
            ('trailing',trailing_scenarios.all_scenarios),('trigger',trigger_scenarios.all_scenarios),
            ('modify',modify_scenarios.all_scenarios),('standard',scenarios.all_scenarios)]

# Also observed in target cleanup. Do not infer one-to-one exception handling
# correspondence from equality of the normal return paths.
CLEANUP={'cleanup_5945b10':0x5945b10,'cleanup_5947550':0x5947550,
         'cleanup_5953470':0x5953470}
TABLES=((0x936ecc,0x936ee0),(0x936f14,0x936f28))
BODY_HASH=[
    '69712a6423044cdfd8b9a5ddf17ffa1a7c6346381471234df8aa587d04e4b2c6',
    '368701b152fa985ad4852bfa862db2edefb73b7c15f5c425be49a1e259f6ecc4',
]

def as_text(lines):
    return ('\n'.join(lines)+'\n').encode()

def compact(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'))

def counts(items):
    return dict(sorted(collections.Counter(items).items()))

def decoder(blob,start):
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    md.detail=True
    code=list(md.disasm(blob,start))
    require(code and code[-1].address+code[-1].size==start+len(blob),'decode exact extent')
    return code

def inspect_target(image):
    from capstone.x86 import X86_OP_IMM,X86_REG_RIP,X86_OP_MEM
    from foundation_lsda_call_site import decode_lsda
    import re
    require(digest(image.blob)==TARGET,'Linux x86-64 node #115 SHA-256')
    relative=image.relative()
    got=r.imports(image)
    require(got[SAME['memcpy']]=='memcpy','copy import')
    cies, fdes=x.eh_frame_records(image.blob,image.sections)
    fde={f['start']:f for f in fdes if f['start'] in ENGINES}
    cie=cies[fde[ENGINES[0]]['cie']]
    personality=relative[cie['personality_slot']]
    gcc=image.named['.gcc_except_table']
    gcc_bytes=image.blob[gcc['offset']:gcc['offset']+gcc['size']]
    proof={'personality':hex(personality),'functions':{},'targets':{},
           'paired':{name:list(map(hex,pair)) for name,pair in PAIRED.items()}}
    # Check all candidate direct cross references against FDE membership
    # and a complete disassembly of the enclosing function.
    base,raw=image.text_bytes()
    found=[{},{}]
    for m in re.finditer(b'\xe8',raw[:-4]):
        off=m.start()
        va=base+off
        dest=va+5+struct.unpack_from('<i',raw,off+1)[0]
        if dest in ENGINES:
            found[ENGINES.index(dest)][va]=image.fde(va)[0]
    require(found==CALLERS,'direct cross reference set')
    rule=0x44883f0
    rule_body=previous.fde_body(image,rule)
    require(digest(rule_body)=='c498fa57381e2b6733b0fa422fb0b163e5982b8929f08221d5ed3f22c93a495e',
            'activation TIF helper')
    proof['ioc_rule']={'start':hex(rule),'bytes':len(rule_body),'body':digest(rule_body),'sites':{}}
    for address,value in ((0x93e30b,0xff),(0x93eb11,0xee)):
        begin=image.offset(address)
        require(image.blob[begin:begin+20]==bytes([value])*20,'minimum exemption address')
    proof['minimum_users']={'0x93e30b':'ff'*20,'0x93eb11':'ee'*20}
    seen_callers={}
    for wide,group in enumerate(found):
        for va,entry in group.items():
            b=previous.fde_body(image,entry)
            insns={i.address:i for i in decoder(b,entry)}
            call=insns[va]
            require(call.mnemonic=='call' and call.operands[0].imm==ENGINES[wide],'caller')
            seen_callers[hex(va)]=[hex(entry),len(b),digest(b),bytes(call.bytes).hex(),hex(ENGINES[wide])]
            if entry in (0x58f1c20,0x58ef750):
                site=(0x58f2f73,0x58f0aa3)[wide]
                test=insns[site]
                slot=site+test.size+test.disp
                require(test.mnemonic=='call' and relative[slot]==rule and
                        (insns[site+6].mnemonic,insns[site+6].op_str)==('mov','bl, 2') and
                        (insns[site+8].mnemonic,insns[site+8].op_str)==('sub','bl, al'),
                        'activation TIF is two minus the predicate')
                proof['ioc_rule']['sites'][hex(site)]=[hex(slot),hex(va)]
    proof['caller_sites']=seen_callers
    contract=[]
    tables=[]
    for wide,entry in enumerate(ENGINES):
        body=previous.fde_body(image,entry)
        require(len(body)==LENGTH and digest(body)==BODY_HASH[wide],'whole FDE')
        code=decoder(body,entry)
        addr={i.address for i in code}
        require(len(addr)==2996,'complete instructions')
        row=fde[entry]
        require(relative[cies[row['cie']]['personality_slot']]==personality,'matching personality')
        lsda=decode_lsda(gcc_bytes,row['lsda'],gcc['address'])
        sites=lsda['call_sites']
        table_digest=digest(bytes.fromhex(lsda['call_site_table_bytes_hex']))
        pads=[int(s['landing_pad'],0) for s in sites if int(s['landing_pad'],0)]
        require(len(sites)==80 and len(pads)==65 and len(set(pads))==52 and all(entry+t in addr for t in pads),'exception pads')
        require(table_digest=='05e9f1048ed7b5184fff3dbdddc23750f0e3e4d9beaf6e45099c7d1d5a7a4059','LSDA call table')
        jump_tables={}
        table_targets=[]
        for table,n in zip(TABLES[wide],(5,4)):
            values=struct.unpack_from('<'+'i'*n,image.blob,image.offset(table))
            targets=[table+d for d in values]
            require(set(targets)<=addr,'table target boundary')
            jump_tables[hex(table)]=list(map(hex,targets))
            table_targets.append([v-entry for v in targets])
        tables.append(table_targets)
        linked={va:name for name,va in {**helpers(wide),**CLEANUP}.items()}
        calls={}
        refs={}
        internal=[]
        words=[]
        for i in code:
            off=i.address-entry
            nxt=i.address+i.size
            ops=i.operands
            rip=any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in ops)
            if i.mnemonic=='call':
                if ops[0].type==X86_OP_IMM:
                    slot=None
                    dest=ops[0].imm
                else:
                    require(rip,'closed indirect call')
                    slot=nxt+i.disp
                    dest=relative.get(slot,slot)
                name=linked[dest]
                if dest==SAME['_Unwind_Resume']:
                    pos=image.offset(dest)
                    op=image.blob[pos:pos+6]
                    require(op[:2]==b'\xff\x25' and
                            got[dest+6+struct.unpack_from('<i',op,2)[0]]==name,'unwind PLT')
                elif dest!=SAME['memcpy']:
                    data=previous.fde_body(image,dest)
                    proof['targets'][hex(dest)]=[name,len(data),digest(data)]
                calls[hex(i.address)]=[name,hex(dest),hex(slot) if slot else None]
                words.append(('call',name,slot))
            elif i.mnemonic.startswith('j') and ops[0].type==X86_OP_IMM:
                dst=ops[0].imm
                require(dst in addr,'branch lands at instruction')
                if i.mnemonic!='jmp': internal.append(hex(i.address))
                words.append((i.mnemonic,dst-entry))
            elif rip:
                dst=nxt+i.disp
                refs[hex(i.address)]=hex(dst)
                key=('table',TABLES[wide].index(dst)) if dst in TABLES[wide] else ('ref',dst)
                words.append((i.mnemonic,key))
            else:
                words.append((i.mnemonic,i.op_str))
        require({a[0] for a in calls.values()}==set(linked.values()),'every helper named')
        require({int(v,0) for v in refs.values()}>=set(DATA.values()),'all source data addresses')
        retry={i.address-(entry-ENGINES[0]):i for i in code}
        storage={}
        for pc,op in ((0x5902f39,'lea r12, [rsp + 0x7b0]'),(0x5902f41,'mov rdi, r12'),
                      (0x590304e,'lea rdi, [rsp + 0x300]'),(0x5903070,'mov rdi, r12'),
                      (0x5903078,'mov edx, 0x2a8'),(0x590307d,'mov rdi, r12'),
                      (0x5903080,'lea rsi, [rsp + 0x300]')):
            insn=retry[pc]
            require(op==insn.mnemonic+' '+insn.op_str,'step stack locations')
            storage[hex(insn.address)]=[op,bytes(insn.bytes).hex()]
        for pc,name in ((0x5902f5b,'step'),(0x590306b,'step'),(0x5903073,'drop_step'),(0x5903088,'memcpy')):
            insn=retry[pc]
            require(calls[hex(insn.address)][0]==name,'retry call target')
            storage[hex(insn.address)]=[name,bytes(insn.bytes).hex()]
        proof['functions'][hex(entry)]=dict(end=hex(entry+len(body)),body=digest(body),bytes=len(body),
            instructions=len(code),conditional=internal,calls=calls,jump_tables=jump_tables,refs=refs,retry=storage,
            lsda=dict(start=hex(row['lsda']),bytes=lsda['header']['call_site_table_length'],sha256=table_digest,
                      call_sites=len(sites),pads_nonzero=len(pads),distinct_pads=len(set(pads))))
        contract.append((code,words))
    require(tables[0]==tables[1],'paired TIF/status jump targets')
    require(tables[0]==[[0x59025c6-ENGINES[0],0x59025b0-ENGINES[0],0x590261a-ENGINES[0],
                          0x59025b0-ENGINES[0],0x59025b0-ENGINES[0]],
                         [v-ENGINES[0] for v in (0x59033ed,0x5903477,0x59034f0,0x59035f0)]],
            'TIF/status target order')
    fields=[]
    paired_calls=[]
    # All semantic differences in operands must be in these disjoint
    # groups. This check does not mask bytes in the code comparison.
    for i,j,lhs,rhs in zip(contract[0][0],contract[1][0],contract[0][1],contract[1][1]):
        require(j.address-i.address==ENGINES[1]-ENGINES[0] and i.size==j.size and
                i.mnemonic==j.mnemonic,'instruction alignment')
        if bytes(i.bytes)!=bytes(j.bytes):
            # Prove the only encoding difference is the single signed
            # displacement under inspection. The raw comparison is separate.
            if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM:
                at,size=i.imm_offset,i.imm_size
            else:
                # Capstone 5.0 reports disp_size=2 for the two 66 0f 6e
                # movd instructions. Verify the signed disp32 from the
                # actual bytes of both instructions, including those two.
                at,size=i.disp_offset,4
                for inst in (i,j):
                    require(at>0 and inst.disp_offset==at and
                            struct.unpack_from('<i',inst.bytes,at)[0]==inst.disp,
                            'signed displacement encoding')
            require(size==4 and bytes(i.bytes[:at])==bytes(j.bytes[:at]) and
                    bytes(i.bytes[at+size:])==bytes(j.bytes[at+size:]),'paired instruction bytes')
        if lhs!=rhs:
            require(j.disp-i.disp==0xb70 and i.disp>=0x7c0 and
                    i.op_str.replace(hex(i.disp),hex(j.disp))==j.op_str,'exchange offset')
            fields.append([hex(i.address),hex(i.disp),hex(j.address),hex(j.disp)])
        elif lhs[0]=='call' and lhs[1] in PAIRED:
            paired_calls.append([hex(i.address),hex(j.address),lhs[1]])
    require(len(fields)==18 and len(paired_calls)==13,'field and paired-call counts')
    proof['fields']=fields
    proof['paired_calls']=paired_calls
    return personality,proof

VECTORS={
    'standard':ROOT/'src/exchange/tests/data/whole_call_115.tsv',
    'modify':ROOT/'src/exchange/tests/data/modify_call_115.tsv',
    'trigger':ROOT/'src/exchange/tests/data/modify_trigger_115.tsv',
    'activation':HERE.parent/'RE-006-i3915-trigger-activation/vectors.tsv',
    'trailing':HERE.parent/'RE-006-i3915-trailing-activation/vectors.tsv',
}

def project(w,lines):
    require(not w.logs and not w.tail_exceptions and not w.stack and not w.finish,'clean return')
    require(len(w.records)==len(w.orders)==sum(w.calls_seen.values()),'paired entry and exit')
    require(set(w.calls_seen)<=set(CALLERS[w.source.wide if w.source else ENGINES.index(w.entry)]),
            'caller group')
    # The compiler can inline different sized copies. Compare every
    # other direct call and also the full allocator operation sequence.
    semantic=[name for name in w.trace if name!='memcpy']
    return dict(vectors=lines, orders=w.orders, records=w.records,
                direct=semantic, inputs=w.extras, outputs=w.returns,
                allocations=sorted(w.live.items()), round_inputs=w.mids, memory_ops=w.memory_ops)

def first_difference(lhs,rhs):
    import itertools
    for field in lhs:
        if lhs[field]!=rhs[field]:
            for n,(a,b) in enumerate(itertools.zip_longest(lhs[field],rhs[field],fillvalue='<end>')):
                if a!=b:
                    return dict(projection=field,index=n,target=a,candidate=b)
    return None

ORIGINAL=[set(range(start,start+LENGTH)) for start in ENGINES]

def run_case(image,case,suite,context):
    context.w.test_trailing=suite=='trailing'
    w,lines,_=previous.run(image,case,kind=context)
    for start,pcs in zip(ENGINES,ORIGINAL):
        if w.source or start!=w.start:
            require(pcs.isdisjoint(w.seen),'unexpected original engine')
    for start,body in w.cleanup.items():
        require(w.replaced[start]==w.trace.count(w.direct[start]),'cleanup substitutions')
        require(all(p not in w.seen for p in range(start,w.image.exact_fde(start)[1])),
                'unexpected original cleanup')
    return project(w,lines)

def witness(case,ref):
    name=case[0]
    if name.startswith('ioc_'):
        require(ref['orders'][-1][8]==1,'activation supplied immediate TIF')
        if name=='ioc_no_position':
            require(ref['records'][-1][0][:2]==('error',hex(NONE+11)),'order-check refusal')
        else:
            counts=[v for k,v in ref['inputs'] if k=='release_links']
            n=1 if name=='ioc_prior_1100' else 2
            require(counts.count(('A',105))==n,'prior release multiplicity')
    if name.startswith('reserve_'):
        require([v for k,v in ref['outputs'] if k=='reserve'][-1]==hex(NONE+3) and
                [v for k,v in ref['inputs'] if k=='release_links'][-1]==('A',101),
                'failed reservation prior release')
        require(ref['records'][-1][0][0]==('error' if name=='reserve_0' else 'ok'),
                'reserve failure before or after a fill')
    if name.startswith('band_'):
        require([v for k,v in ref['outputs'] if k=='price_allowed'][-2:]==[1,0] and
                len(ref['records'][-1][0][2])==1,'price refusal after one execution')
        releases=[(k,v) for k,v in ref['inputs'] if k in ('release_prior','release_links')]
        prefix=[] if name=='band_direct' else [('release_prior',('A',102))]
        require(releases==prefix+[('release_links',('B',100))],'release precedence')
    if name.startswith('minimum_'):
        require(ref['records'][0][0][0]=='ok' and ref['records'][-1][0][:2]==('error',hex(NONE+1)),
                'minimum exception then ordinary rejection')
    if name.startswith(('mid','tie')):
        mode,side=map(int,name[3:].split('_'))
        expected=([(51500,48501),(60000,40001)] if name.startswith('mid')
                  else [(51552,48550),(60060,40041)])
        order=ref['orders'][-1]
        require(order[3]==expected[mode][side] and order[6]==side and order[8]==(1,4)[mode],
                'rounded crossing price/side/TIF')
    if name.startswith('asset'):
        asset=int(name[5:])
        before=[v[2] for k,v in ref['inputs'] if k=='apply_fill']
        quotes=[v[4] for k,v in ref['outputs'] if k=='step' and v[4] is not None]
        after=[v[1] for k,v in ref['outputs'] if k=='apply_fill']
        sizes=[v[1] for k,v in ref['inputs'] if k=='resize']
        emitted=[asset for (row,_,_) in ref['records'] for line,asset in row[2]]
        require(before==quotes and len(before)==3 and
                [v[2] for v in before]==after==sizes==emitted==[asset]*3,'asset provenance')
    if name in ('retry3','retry4','no_retry3','no_retry4'):
        retry=int(name.startswith('retry'))
        require(ref['direct'].count('step')==1+retry and ref['direct'].count('retry_account')==retry,
                'single conditional retry')
    if name=='child_order':
        require(ref['orders'][-1][12]==[102],'child OID')
    if name=='builder_fill':
        require([o[13] for o in ref['orders']]==[2,1] and
                ref['direct'].count('clone_builder_rows')>=2,'builder propagation')
    if name=='trigger_tree':
        require(ref['direct'].count('trigger_tree_next')==67,'stored-order tree walk')
    if name=='many_flips':
        require(ref['direct'].count('apply_fill')==24,'reversal sweep')
    if name=='many':
        require(ref['direct'].count('apply_fill')==12,'twelve-maker sweep')
    if name=='saturate':
        require(any(v.startswith('book 18446744073709551615 ') for v in ref['vectors']),
                'saturating ID')

def controls(image,directory,wide,personality,ref,cleanup):
    # Each change is compiled from source, redirected from the same caller
    # and compared to fresh target state. A halt is not counted as a hit.
    mutations=[
        ('release_order',
         'let Some(admitted) = ctx.admit() else {\n        backup.moved();\n        release_core(copy.p());\n        input.release_request();',
         'let Some(admitted) = ctx.admit() else {\n        backup.moved();\n        input.release_request();\n        release_core(copy.p());',
         [('extra','builder_clone')]),
        ('tick_price','tick_size(house, asset, px)','tick_size(house, asset, 0)',
         [('extra','overflow')]),
        ('priority','self.priority != 0 && self.tif != 1','self.priority != 0 && self.tif != 0',
         [('extra','phase_flags')]),
        ('retry','self.exchange.b(0x7b9) == 0','self.exchange.b(0x7b9) != 0',
         [('extra','retry3'),('extra','no_retry3')]),
        ('saturate','next.saturating_add(1)','next.wrapping_add(1)',[('extra','saturate')]),
        ('prior_close','if self.immediate && self.prior {',
          'if self.immediate && self.prior && result.remaining != 0 {',[('extra','ioc_prior_900')]),
        ('prior_links','self.pending_releases(sweep, true);','',
          [('extra','reserve_0'),('extra','reserve_820000')]),
        ('reduce_cancel','result.cancel_maker(maker, 10)','result.cancel_maker(maker, 9)',
         [('extra','stale_0')]),
        ('self_cancel','result.cancel_maker(maker, 9)','result.cancel_maker(maker, 10)',
         [('standard','self_trade')]),
        ('trigger_filter','core.b(0xa0) != 1','core.b(0xa0) != 2',[('extra','queue_flip')]),
        ('activated_remainder','(rested && !ctx.prior) as u8','rested as u8',
         [('activation','limit_sell_cross')]),
        ('settlement_asset','            record.q(0x248),','            record.q(0x248) % DEX,',
         [('extra','asset10001')]),
        ('close_code','e.put(0x110, 1u8)','e.put(0x110, if self.reduce != 0 {2u8} else {1u8})',
         [('extra',name) for name in ('tie0_0','tie0_1','tie1_0','tie1_1')]),
    ]
    examples={(suite,case[0]):case for suite,cases in suites() for case in cases()}
    src=(HERE/'engine.rs').read_text(encoding="utf-8")
    altered=directory/'changed.rs'
    results=[]
    sites=set()
    for name,old,new,cases in mutations:
        require(src.count(old)==1,'unique source alteration '+name)
        altered.write_text(src.replace(old,new), encoding="utf-8")
        changed=Rebuild(image,directory,wide,personality,altered)
        changed.cleanup=cleanup
        trial=Reset(run_kind(changed,wide)(image))
        for suite,key in cases:
            case=examples[suite,key]
            a=run_case(image,case,suite,ref)
            b=run_case(image,case,suite,trial)
            diff=first_difference(a,b)
            require(diff is not None,'undetected '+name+' '+key)
            changed_sites=sorted(set(o[0] for o,l,r0 in zip(a['orders'],a['records'],b['records']) if l!=r0))
            sites.update(changed_sites)
            results.append(dict(control=name,suite=suite,case=key,candidate=changed.meta['body'],
                                observed=diff,changed_engine_replies=changed_sites))
            print('control',wide,name,key,diff['projection'],changed_sites,flush=True)
        del trial
    require(sites==set(map(hex,CALLERS[wide])),'sensitivity at every caller')
    return results

def profile():
    return dict(pcs=collections.Counter(),edges=collections.defaultdict(set),
                instructions=0,seen=set(),stubs=collections.Counter(),calls=collections.Counter(),
                trace=collections.Counter(),direct=set(),statuses=collections.Counter(),
                cleanup=collections.Counter(),step_displacements=collections.Counter(),
                events=collections.Counter(),steps=0,inputs=collections.Counter(),
                outputs=collections.Counter(),returns=collections.Counter())

def add_profile(stats,w):
    stats['pcs'].update(w.visited)
    for a,b in w.edges: stats['edges'][a].add(b)
    stats['instructions']+=sum(w.visited.values())
    stats['steps']+=w.steps
    stats['stubs'].update(w.stubbed)
    stats['calls'].update(w.calls_seen)
    stats['seen'].update(w.real.hit-set(ENGINES))
    stats['trace'].update(w.trace)
    stats['cleanup'].update({hex(k):v for k,v in w.replaced.items()})
    stats['step_displacements'].update(w.step_displacements)
    stats['direct'].update(w.used)
    stats['inputs'].update(k for k,v in w.extras)
    stats['outputs'].update(k for k,v in w.returns)
    for kind,v in w.returns:
        if kind=='step': stats['statuses'][str(v[0])]+=1
    for row,tags,events in w.records:
        stats['events'].update(map(str,tags))
        stats['returns'][row[0]+('/'+row[1] if row[0]=='error' else '')]+=1

def summarize(stats,body,entry):
    code=decoder(body,entry)
    conditional={i.address for i in code if i.mnemonic.startswith('j') and i.mnemonic!='jmp'}
    calls={i.address for i in code if i.mnemonic=='call'}
    pc=set(stats['pcs'])
    require(pc<={i.address for i in code},'instruction boundaries')
    branch_both=[p for p in conditional if len(stats['edges'][p])==2]
    require(stats['direct']<=calls and sum(stats['calls'].values())==sum(stats['returns'].values()),'profile')
    return dict(instructions=len(code),visited=len(pc),branch_sites=len(conditional),
                visited_branches=len(conditional&pc),both_edges=len(branch_both),
                destinations={hex(p):list(map(hex,sorted(v))) for p,v in sorted(stats['edges'].items()) if v},
                unvisited_branches=list(map(hex,sorted(conditional-pc))),
                direct_sites=len(calls),visited_calls=list(map(hex,sorted(stats['direct']))),
                unvisited_calls=list(map(hex,sorted(calls-stats['direct']))),
                callers={hex(k):v for k,v in sorted(stats['calls'].items())},
                helper_entries=list(map(hex,sorted(stats['seen']))),
                step_drop_rsp={hex(k):v for k,v in stats['step_displacements'].items()},
                **{k:stats[k] for k in ('steps','stubs','trace','cleanup','statuses','returns','events','inputs','outputs')},
                engine_steps=stats['instructions'])

def differential(image,wide,source,ref,extra_lines,helper_rows,raw_log):
    trial=Reset(run_kind(source,wide)(image))
    ref_stats,src_stats=profile(),profile()
    suites_report={}
    for suite,cases in suites():
        lines=[]
        ops=0
        case_count=0
        calls=collections.Counter()
        for case in cases():
            a=run_case(image,case,suite,ref)
            b=run_case(image,case,suite,trial)
            diff=first_difference(a,b)
            require(diff is None,f'layout {wide} {suite}/{case[0]}: {diff}')
            if suite=='extra':
                witness(case,a)
                helper_rows.append(compact(dict(layout=wide,scenario=case[0],
                    **{k:a[k] for k in ('orders','records','direct','inputs','outputs','round_inputs')})))
            calls.update(ref.w.calls_seen)
            lines.extend(a['vectors'])
            ops+=len(case[2])
            case_count+=1
            add_profile(ref_stats,ref.w)
            add_profile(src_stats,trial.w)
            raw_log.append(' '.join(map(str,[wide,suite,case[0],len(case[2]),len(a['orders']),
                len(a['vectors']),ref.w.steps,trial.w.steps,digest(compact(a).encode()),
                digest(compact(b).encode())])))
        text=as_text(lines)
        if suite in VECTORS:
            require(text==VECTORS[suite].read_bytes(),'stored #115 output drift '+suite)
        elif wide==0:
            extra_lines.extend(lines)
        else:
            require(lines==extra_lines,'extra cases differ by layout')
        suites_report[suite]=dict(cases=case_count,operations=ops,lines=len(lines),
                                  engines=sum(calls.values()),sha256=digest(text))
        print('suite',wide,suite,compact(suites_report[suite]),flush=True)
    require(set(ref_stats['calls'])==set(CALLERS[wide]),'all callers')
    require(set(ref_stats['statuses'])==set('0123'),f'all maker statuses: {ref_stats["statuses"]}')
    for pc in (0x5901e8f,0x5901f6a,0x5902237,0x590238f,0x59023c4,0x590371c,
               0x59038ba,0x5903919,0x59042a3,0x59042db,0x59042e8,0x5904c69,
               0x5905123,0x5905267):
        require(pc+ENGINES[wide]-ENGINES[0] in ref_stats['pcs'],'targeted ownership/tree branch')
    require(set(src_stats['cleanup'])==set(map(hex,source.cleanup)),'both rebuilt drops')
    for stats in (ref_stats,src_stats):
        require(stats['trace']['drop_step']==stats['trace']['retry_account']==
                sum(stats['step_displacements'].values())>0,'replaced stack values')
    return dict(suites=suites_report,target=summarize(ref_stats,previous.fde_body(image,ENGINES[wide]),ENGINES[wide]),
                candidate=summarize(src_stats,source.body,source.start))

def binary_comparison(body,source):
    a=body
    b=source.body
    require(len(a)!=len(b),'recheck comparison mode')
    # Bit i is one iff both symbols contain byte i and those bytes differ.
    bits=bytearray((min(len(a),len(b))+7)//8)
    different=[i for i,(x,y) in enumerate(zip(a,b)) if x!=y]
    for i in different: bits[i//8]|=1<<(i%8)
    return dict(mode='extent-mismatch',target_length=len(a),candidate_length=len(b),
                overlap=min(len(a),len(b)),aligned_equal=min(len(a),len(b))-len(different),
                first_difference=different[0],different_bits_le=bits.hex(),masks=[])

def window(start,target_bytes,source_bytes,offset):
    packet=str(HERE.relative_to(ROOT))
    return dict(id='node115-perp-insert-%x'%start,target='node115',component='orderbook',
                label='Perpetual matching loop at %#x'%start,
                source_kind='rustc 1.95.0 standalone function linked at 0x8000000 for static replay',
                start=start,end=start+len(target_bytes),target_body_sha256=digest(target_bytes),
                evidence=packet+'/records.json',comparison_mode='extent-mismatch',
                boundary_basis='Complete FDE, decoded call sites, LSDA and independently compiled symbol',
                source=dict(path=packet+'/bodies.bin',encoding='binary',offset=offset,
                            length=len(source_bytes),body_sha256=digest(source_bytes)))

def emit(path,blob,save):
    if save:
        path.write_bytes(blob)
    else:
        require(path.read_bytes()==blob,'drift '+str(path.relative_to(ROOT)))

def rebuilt_cleanup(image,personality):
    from drops import DropBuild
    report=json.loads((HERE/'drops.json').read_text(encoding="utf-8"))
    require(report['target']==TARGET and report['source']==digest((HERE/'drop.rs').read_bytes()),
            'cleanup proof provenance')
    bodies={}
    for entry in (SAME['drop_step'],SAME['drop_sweep']):
        with tempfile.TemporaryDirectory() as folder:
            body=DropBuild(Path(folder),entry,personality)
            require(body.meta==report['bodies'][hex(entry)]['build'],'cleanup binary')
            bodies[entry]=body
    return bodies

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--save',action='store_true')
    mode.add_argument('--controls-only',action='store_true')
    args=parser.parse_args()
    for i,u in enumerate('GHIJKLM'):
        r.USERS[u]=bytes([0x67+i])*20
        r.NAMES[r.USERS[u]]=u
    for u,value in [('X',0xff),('Y',0xee)]:
        r.USERS[u]=bytes([value])*20
        r.NAMES[r.USERS[u]]=u
    image=x.load_image()
    personality,proof=inspect_target(image)
    rust=run(['rustc','-Vv'])
    require('rustc 1.95.0 ' in rust and 'host: x86_64-unknown-linux-gnu' in rust,'Rust host and release')
    report=dict(task='RE-006',issue=3915,target=TARGET,source=digest((HERE/'engine.rs').read_bytes()),
                rust=rust.splitlines(),linker=run(['ld','--version']).splitlines()[0],
                target_inspection=proof,layouts=[])
    bodies=b''
    objects=b''
    windows=[]
    extra_lines=[]
    helper_rows=[]
    raw_log=['wide suite case operations inserts output_lines target_steps candidate_steps target_projection_sha256 candidate_projection_sha256']
    cleanup=rebuilt_cleanup(image,personality)
    report['cleanup']={hex(k):v.meta['body'] for k,v in cleanup.items()}
    for wide,entry in enumerate(ENGINES):
        with tempfile.TemporaryDirectory() as tmp,tempfile.TemporaryDirectory() as other:
            folder=Path(tmp)
            first=Rebuild(image,folder,wide,personality)
            first.cleanup=cleanup
            second=Rebuild(image,Path(other),wide,personality)
            require(first.body==second.body and first.meta==second.meta,'independent rebuild')
            target=previous.fde_body(image,entry)
            comparison=binary_comparison(target,first)
            windows.append(window(entry,target,first.body,len(bodies)))
            bodies+=first.body
            objects+=first.unlinked
            print('build',wide,len(first.body),digest(first.body),'extent-mismatch',flush=True)
            ref=Reset(run_kind(None,wide)(image))
            negatives=controls(image,folder,wide,personality,ref,cleanup)
            if not args.controls_only:
                tests=differential(image,wide,first,ref,extra_lines,helper_rows,raw_log)
                report['layouts'].append(dict(entry=hex(entry),build=first.meta,
                        comparison=comparison,source_mutations=negatives,**tests))
            del ref
    if args.controls_only:
        return
    for name,blob in [('records.json',(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()),
                      ('bodies.bin',bodies),('objects.bin',objects),('cases.log',as_text(raw_log)),('extra.tsv',as_text(extra_lines)),
                      ('extra.jsonl',as_text(helper_rows))]:
        emit(HERE/name,blob,args.save)
    emit(ROOT/'research/byte-windows/ob-perploop.json',as_text([compact(dict(schema_version=1,windows=windows))]),args.save)
    print('verified',len(raw_log)-1,'scenario comparisons and',len(helper_rows),'additional traces')

if __name__=='__main__':
    main()
