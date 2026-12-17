"""Interpret the node #115 status task with two synthetic shared owners."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.with_name('RE-012-node115-visor-state-publication')))
from publication import Publication, x, require

TASK, PEERS, WRITER, OLD, SOURCE, CLONE, BUF = (
    x.HEAP_BASE + i for i in (0,0x200,0x400,0x1000,0x5000,0x9000,0x10000))
TREE = 1<<63
POLL, SNAPSHOT, COMPARE, ROWS, REPORT = 0x5a61e40,0x4fac310,0x4e06b40,0x4e56dc0,0x4e3f760
SEQUENCE, FRAME, IP, STATUS = 0x50457f0,0x50e7c90,0x5a2ff40,0x4fac950
LOCKS = {0x5a61fd4:'f00fb04d10', 0x5a62013:'f0410fb00c24',
         0x4fac350:'f0480fb10b', 0x4fac3ff:'f0480fc103'}
LABEL = b'child_peers status'


class Report(Publication):
    def __init__(self, im, patches=None):
        super().__init__(im,patches)
        self.real.update({SNAPSHOT,COMPARE,ROWS,REPORT,SEQUENCE,FRAME,IP,STATUS,
                          0x5213860,0x58571d0,0x4fcedd0,0x5135900,0x5079cc0,0x50a2ad0,0x50a3340})
        self.real.update({0x5200490,0x58272e0,0x5aaa630,0x5822910,0x5821f30,0x5a2f550,0x5a2f760})
        self.calls.update({0x5a52490:self.drop_timer,0x51e8720:self.release_tree})
        self.slots.update({0x5cf2150:self.arm,0x5cf2d30:self.timer})
        require(self.read_code(0x5a2f9af,4).hex()=='f048ff08','timer refcount')
        self.cache[0x5a2f9af]=x.Insn(0x5a2f9af,4,'drop')
        for va,encoded in LOCKS.items():
            size=len(encoded)//2
            require(self.read_code(va,size).hex()==encoded,'lock encoding')
            self.cache[va]=x.Insn(va,size,'atomic')
        self.stream=WRITER+24
        self.step_limit=1_000_000

    def arm(self,m):
        p,seconds,nanos,loc=self.args()
        require((seconds,nanos,loc)==(30,0,0x64b81a8),'duration conversion')
        self.store_bytes(p,struct.pack('<QQ',0,TASK+0x180)+bytes(96))
        self.memory.write(TASK+0x180,8,2)
        self.events.append('arm')

    def drop_timer(self,m):
        require(self.regs[x.RDI]==TASK+0x58 and self.read(TASK+0x180,8)==1,'timer release')

    def timer(self,m):
        p,task,_,_=self.args()
        require(p==TASK+0x48 and task==TASK+0x100,
                'relative wait')
        require(self.read(WRITER+16,1)==self.read(PEERS+16,8)==0,'lock held over sleep')
        self.events.append('wait')
        self.regs[x.RAX]=int(not self.ready)
        self.ready=False

    def release_tree(self,m):
        self.memory.write(self.regs[x.RDI],8,0)

    def allocate(self,m):
        n=self.regs[x.RDI]
        if 'clock' in self.events:
            require(n==128,'initial JSON buffer')
            self.live[BUF]=n
            self.regs[x.RAX]=BUF
        else:
            require(0<n<=0x1000 and self.cursor+n<BUF,'snapshot allocation')
            self.regs[x.RAX]=self.cursor
            self.cursor+=n

    def free(self,m):
        p,n,_,_=self.args()
        if p == BUF:
            require(self.live.pop(p)==n, 'JSON release')
        else:
            require(OLD<=p<BUF and n%24==0, 'queue release')

    def literal(self,m):
        vec,p,n,_=self.args()
        text=self.raw(p,n)
        require(text in (LABEL,b'Ip',b'verified',b'connection_count') or
                (text.count(b'.')==3 and text.replace(b'.',b'').isdigit()),'literal')
        self.append(vec,text)
        self.regs[x.RAX]=0

    def clock(self,m):
        require(self.read(WRITER+16,1)==1 and self.read(PEERS+16,8)==0,'lock order')
        super().clock(m)

    def atomic(self,row):
        pc=row.va
        if pc==0x4fac3ff:
            require(self.regs[x.RBX]==PEERS+16,'snapshot release')
            v=self.read(PEERS+16,8)
            self.memory.write(PEERS+16,8,self.add_sub(v,self.regs[x.RAX],0,8,False))
            self.regs[x.RAX]=v
            self.events.append('unlock')
        else:
            if pc==0x4fac350:
                where,width=self.regs[x.RBX],8
                self.events.append('snapshot')
            else:
                where,width=(self.regs[x.RBP]+16 if pc==0x5a61fd4 else self.regs[x.R12]),1
            require(where==(PEERS if width==8 else WRITER)+16,'atomic address')
            self.add_sub(self.regs[x.RAX]&x.MASK[width],self.read(where,width),0,width,True)
            require(self.zf,'uncontended lock')
            self.memory.write(where,width,self.regs[x.RCX])
        return row.next

    def step(self,row):
        if row.op=='drop':
            p=self.regs[x.RAX]
            require(p==TASK+0x180,'timer handle')
            self.memory.write(p,8,self.add_sub(self.read(p,8),1,0,8,True))
            return row.next
        if row.op=='atomic':
            return self.atomic(row)
        if row.va==COMPARE:
            self.events.append('compare')
        if row.va==REPORT:
            self.events.append('report')
        return super().step(row)

    def layout(self,at,base,kind,rows):
        n=len(rows)
        def put(node,offset,size,v):
            self.memory.write(node+offset,size,v)
        if kind!='tree':
            cap=n+3
            head=0 if kind=='ring' else cap-(1+n//2)
            desc=(cap,base,head,n)
            for i,(ip,flag,count) in enumerate(rows):
                p=base+24*((i+head)%cap)
                self.store_bytes(p,ip)
                self.store_bytes(p+8,struct.pack('<QB',count,flag))
        else:
            def node(p, values, parent, index):
                require(len(values)<=11,'node full')
                put(p,0xb0,8,parent)
                put(p,0xe4,2,index)
                put(p,0xe6,2,len(values))
                for i,(ip,flag,count) in enumerate(values):
                    self.store_bytes(p+0xb8+i*4,ip)
                    self.store_bytes(p+i*16,struct.pack('<QB',count,flag))
            if n <= 11:
                node(base,rows,0,0)
                desc=(TREE,base if n else 0,0,n)
            else:
                parts=(n+12)//12
                keys=[]
                pos=0
                for i in range(parts):
                    remain=parts-i
                    k=(n-pos-remain+1)//remain
                    leaf=base+0x200*(i+1)
                    node(leaf,rows[pos:pos+k],base,i)
                    put(base,0xe8+i*8,8,leaf)
                    pos+=k
                    if remain>1:
                        keys.append(rows[pos])
                        pos+=1
                node(base,keys,0,0)
                desc=(TREE,base,1,n)
        self.store_bytes(at,struct.pack('<4Q',*desc))

    def poll(self,ready):
        self.ready=ready
        result=self.run(POLL,{x.RDI:TASK,x.RSI:TASK+0x100})
        require(result&255==1 and self.read(TASK+0xc8,1)==3,'pending')

    def sample(self,old,new,time):
        self.memory.reset()
        self.line=None
        self.events,self.live,self.cursor=[],{},CLONE
        self.now=time[1]
        self.times={time[1]:time[0].encode()}
        self.store_bytes(TASK,struct.pack('<2Q',PEERS,WRITER))
        self.memory.write(TASK+0xc8,1,0)
        self.memory.write(PEERS+16,8,0)
        self.memory.write(WRITER+16,1,0)
        self.memory.write(self.stream+0xaa,1,0)
        self.layout(PEERS+24,SOURCE,*new)
        self.poll(False)
        require(self.events==['arm','wait'] and self.read(TASK+16,8)==TREE+1,'first wait')
        if old is not None:
            self.layout(TASK+16,OLD,*old)
        before=self.raw(TASK+16,32)
        self.poll(True)
        after=self.raw(TASK+16,32)
        require(not self.live and self.events[-1]=='wait','rearm')
        if 'report' in self.events:
            require(self.read(TASK+40,8)==len(new[1]) and after!=before,'snapshot commit')
        else:
            require(before==after,'cache replaced on equality')
        return self.events,self.line

    def wire(self, new):
        self.memory.reset()
        self.events,self.cursor=[],CLONE
        owner,request,result,slot,encoder,out=(TASK+i for i in (0x800,0x880,0x900,0xa00,0xb00,0xc00))
        self.layout(PEERS+24,SOURCE,*new)
        for p,v in [(PEERS+16,0),(owner+8,PEERS),(request,1),(slot,result)]:
            self.memory.write(p,8,v)
        self.run(0x5a5dbc0,{x.RDI:result,x.RSI:owner,x.RDX:0x0100007f,x.RCX:request})
        require(self.events==['snapshot','unlock'] and self.read(result,8)==4,'Peers response')
        self.store_bytes(encoder+16,struct.pack('<3Q',0x10000,BUF,0))
        self.run(0x5aaa810,{x.RDI:out,x.RSI:slot,x.RDX:encoder})
        require(self.read(out,8)==8,'encoder result')
        return self.raw(BUF,self.read(encoder+32,8))
