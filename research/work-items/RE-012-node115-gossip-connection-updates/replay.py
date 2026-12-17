"""Offline instruction replay of #115's client block and transaction fan-out."""
from pathlib import Path
from struct import pack, unpack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]/'tools'))
import bole_rate115 as x
from byte_progress import require
from action_wire_usd_send_digest_115 import keccak256

RELAY = 0x5a63100
REAL = {RELAY, 0x4fba210, 0x4f34aa0, 0x4f0fce0, 0x4fbb630, 0x583f8e0, 0x4fd4270,
        0x5b74af0, 0x4e1a100, 0x4e36fb0, 0x5a8a610,
        0x57e6750, 0x4dc8e00, 0x57fae00, 0x57eb000, 0x4ddd0b0, 0x5812ad0,
        0x57fba40, 0x15ed960, 0x162a9a0, 0x16290d0,
        0x4ddc860, 0x57fbe10, 0x580ef70, 0x581a8b0, 0x63efe40, 0x5cda910, 0x5cdad40, 0x5cda380}
CTX, TABLE, CFG, LOCK, INPUT, BLOCK, BODY, KEYS, ADDRS, MAP, TLS, RNG, ROWS, DATA = (
    x.HEAP_BASE+i for i in (0,0x100,0x200,0x300,0x700,0x800,0x900,0xb00,0x1000,
                            0x1100,0x1400,0x1500,0x2000,0x3000))
HEAP = x.HEAP_BASE+0x18000
MOVE,COPY,CMP = 1<<32,(1<<32)+8,(1<<32)+16
NIL,MAX = 1<<63,(1<<64)-1


def words(*args):
    return pack('<'+'Q'*len(args),*args)


def ip(key):
    return key.to_bytes(4,'big')


def key(index):
    return bytes.fromhex(index)


class Relay(x.Machine):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.r,self.w = self.memory.read,self.memory.write
        self.raw,self.put_bytes = self.memory.bytes_at,self.memory.put_bytes
        self.memory.statics = im.relative().copy()
        self.memory.statics.update({0x64df508:COPY,0x64df568:MOVE,0x64dfb50:CMP})
        self.real = REAL
        self.slots = {COPY:self.copy,MOVE:self.copy,CMP:self.compare,
                      0x6355830:self.allocate,0x635de30:self.release,
                      0x1629690:self.now,
                      0x5bc3d60:self.grow_failures,0x5a8e7c0:self.drop_msg,0x150b310:self.report}
        self.calls = {0x5861530:self.encode,0x4f24140:self.config,
                      0x5c842e0:self.timer,0x5c84210:self.elapsed,0x57d2c90:self.refresh,
                      0x5a3ba30:self.drop_other}
        for pc in (0x5a632df,0x5a63820,0x5a63935,0x5a63c94,0x5a63d7f,0x5a63d93,
                   0x5a63e7a,0x5a63ef0,0x5a63f0c,0x5a64070,0x5a640c4,0x5a640dd,
                   0x4fba21d,0x4f34aaf,0x581aa4d):
            require(self.read_code(pc,1)==b'\xf0','atomic')
            inner = x.decode(self.read_code,pc+1)
            require(inner.op in ('inc','dec','or'),'atomic opcode')
            self.cache[pc] = x.Insn(pc,inner.size+1,'atomic',inner)
        for pc,code,op in [(0x57fba86,'480fbec0','sx'),
                           (0x57fbb01,'0fbef0','sx'),(0x57fbb92,'0fbec9','sx'),
                           (0x5a639e1,'4d0fbed2','sx'),(0x581a8c1,'f04c0fc17708','reserve'),
                           (0x5a6347c,'f0410fb04e10','table'),(0x5a64052,'f00fb00f','unlock'),
                           (0x4fbb664,'f00fb00b','settings'),(0x4fbb854,'f00fb00b','settings'),
                           (0x5a63cc6,'f0490fb1b6c0010000','publish'),
                           (0x5a63d17,'f0490fb18e10010000','wake'),
                           (0x4e36fc6,'64488b042500000000','tls'),
                           (0x4e36fd6,'64803c2560fbffff01','ready'),
                           (0x15eda7e,'480fa5c7','shift'),
                           (0x5a63c2e,'48f7e9','wide'),(0x162aa5a,'48f7e9','wide')]:
            size = len(code)//2
            require(self.read_code(pc,size).hex()==code,op)
            self.cache[pc] = x.Insn(pc,size,op)

        # ROL r64, {1,imm8} in Keccak-f. All observed consumers use
        # the result only. A later flag-setting op precedes each branch.
        pc,end = im.exact_fde(0x5cda380)
        while pc<end:
            try:
                row = x.decode(self.read_code,pc)
            except x.EvidenceError:
                rex,op,rm,imm = self.read_code(pc,4)
                require(rex in (72,73) and op in (193,209) and 192<=rm<=199,'rotate')
                count = 1 if op==209 else imm&63
                reg = (rm&7) | ((rex&1)<<3)
                row = x.Insn(pc,3 if op==209 else 4,'rol',reg,count)
                self.cache[pc] = row
            pc = row.next

    def step(self,row):
        self.last = row.va
        op,g = row.op,self.regs
        if op=='rol':
            value = g[row.a]
            g[row.a] = ((value<<row.b)|(value>>(64-row.b)))&MAX
            return row.next
        if op=='atomic':
            return super().step(row.a)
        if op in ('settings','table','unlock','publish','wake'):
            addr,width,reg = {
                'settings':(g[x.RBX],1,x.RCX),'table':(g[x.R14]+16,1,x.RCX),
                'unlock':(g[x.RDI],1,x.RCX),'publish':(g[x.R14]+0x1c0,8,x.RSI),
                'wake':(g[x.R14]+0x110,8,x.RCX)}[op]
            require(self.r(addr,width)==g[x.RAX]&x.MASK[width],'uncontended compare/exchange')
            self.w(addr,width,g[reg])
            self.zf = True
            return row.next
        if op=='reserve':
            slot = g[x.RDI]+8
            old = self.r(slot,8)
            self.w(slot,8,self.add_sub(old,g[x.R14],0,8,False))
            g[x.R14] = old
            return row.next
        if op=='sx':
            dst,src,width = {0x57fba86:(x.RAX,x.RAX,8),0x57fbb01:(x.RSI,x.RAX,4),
                             0x57fbb92:(x.RCX,x.RCX,4),0x5a639e1:(x.R10,x.R10,8)}[row.va]
            g[dst] = (((g[src]&255)^128)-128)&x.MASK[width]
            return row.next
        if op=='tls':
            g[x.RAX] = TLS+0x4a8
            return row.next
        if op=='ready':
            self.zf = True
            return row.next
        if op=='shift':
            n = g[x.RCX]&63
            g[x.RDI] = (g[x.RDI]<<n | g[x.RAX]>>(64-n)) & MAX
            return row.next
        if op=='wide':
            product = ((g[x.RAX]^NIL)-NIL)*((g[x.RCX]^NIL)-NIL)
            g[x.RAX],g[x.RDX] = product&MAX,(product>>64)&MAX
            return row.next
        if row.va==0x5cda910:
            self.update(self)
        if row.va==0x5cdad40:
            self.events += 'D'
        if row.va==0x57e6750:
            require(self.raw(g[x.RSI],32)==self.digest,'transaction key')
        if row.va==0x4fbb630:
            require(g[x.RSI]==LOCK+16,'tracker guard')
            self.local = self.r(g[x.RDX],1)
        if row.va==0x5a632c2:
            self.enabled = self.r(g[x.RSP]+0x130,8)!=NIL+1
        if row.va==0x5a63675:
            require(self.r(TABLE+16,1)==1 and not self.removed,'selection lock')
            self.attempts.append(self.r(g[x.RSP]+0x100,8))
        if row.va==0x4ddc860:
            require(self.r(TABLE+16,1)==1 and g[x.RSI]==TABLE+24,'removal lock')
            self.removed.append(self.r(g[x.RDX],8))
        if row.va==0x5a63b6f:
            self.delays.append(self.xmm[0]&MAX)
        return super().step(row)

    def copy(self,m):
        dst,src,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n<=0x2000,'copy length')
        self.memory.copy(dst,src,n)
        m.regs[x.RAX] = dst

    def compare(self,m):
        a,b,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n==32,'digest width')
        left,right = self.raw(a,n),self.raw(b,n)
        m.regs[x.RAX] = ((left>right)-(left<right))&MAX

    def allocate(self,m):
        n = m.regs[x.RDI]
        require(0<n<=4096,'allocation')
        m.regs[x.RAX] = self.bump
        if n==40:
            self.owners.append(self.bump)
        self.bump += (n+15)&~15

    def release(self,m):
        self.frees.append([m.regs[x.RDI],m.regs[x.RSI]])

    def grow_failures(self,m):
        ptr = m.regs[x.RDI]
        require(self.r(ptr,8)==0,'initial failed list')
        self.put_bytes(ptr,words(8,self.bump))
        self.bump += 64

    def drop_msg(self,m):
        owner = self.r(m.regs[x.RDI],8)
        require(owner in self.owners and self.r(owner,8)==0,'final message release')

    def drop_other(self,m):
        require(bool(self.removed),'unrelated connection fields')

    def now(self,m):
        self.events += 'N'
        self.put_bytes(m.regs[x.RDI],self.sample)

    def timer(self,m):
        m.keep_rdx = True
        m.regs[x.RAX],m.regs[x.RDX] = 1,100

    def elapsed(self,m):
        self.put_bytes(m.regs[x.RDI],words(1,0,0))

    def encode(self,m):
        out,pair,first,second = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX))
        require(first==second==0,'serializer flags')
        block,extra = unpack('<QQ',self.raw(pair,16))
        if pair==INPUT:
            require((block,extra)==self.input,'original pair')
            self.events += 'F'
        else:
            require((block,extra)==(BLOCK,0) and self.r(BLOCK,8)==3,'bare projection')
            self.events += 'B'
        self.put_bytes(out,words(16,block+extra,16))
        m.regs[x.RAX] = out

    def config(self,m):
        self.events += 'C'
        m.regs[x.RAX] = CFG

    def refresh(self,m):
        require(m.regs[x.RDI]==LOCK+24 and self.r(LOCK+16,1)==1,'refresh')
        self.events += 'R'

    def report(self,m):
        self.events += '!'

    def update(self,m):
        src,n = m.regs[x.RSI],m.regs[x.RDX]
        require(self.raw(src,n)==self.tx and self.raw(m.regs[x.RDI],218)==bytes(208)+words(136)+bytes([1,0]),'keccak input')
        self.events += 'H'

    def ring(self,addr,ptr,items,cap,head,stride):
        require(len(items)<cap,'capacity')
        self.put_bytes(addr,words(cap,ptr,head,len(items)))
        for i,data in enumerate(items):
            require(len(data)==stride,'stride')
            self.put_bytes(ptr+(head+i)%cap*stride,data)

    def contents(self,addr,stride):
        cap,ptr,head,n = unpack('<4Q',self.raw(addr,32))
        require(head<cap<=120 and n<=cap,'ring bounds')
        return [ptr+(head+i)%cap*stride for i in range(n)]

    def row(self,index,peer,offset):
        conn,addr,group,limit,known,closed = peer
        slot = ROWS+(offset+index)%10*176
        chan = DATA+index*0x2800
        ctr,segment = chan+0x200,chan+0x400
        self.peers[conn] = chan
        self.w(slot,8,conn)
        hashes = list(map(key,known))
        self.ring(slot+8,chan+0x800,hashes,120,self.head,32)
        self.ring(slot+40,chan+0x1800,sorted(hashes),120,(self.head+1)%120,32)
        self.put_bytes(slot+72,words(limit,0,chan,ctr))
        self.put_bytes(slot+168,ip(addr)+bytes([group]))
        self.put_bytes(ctr,words(2,1,0))
        self.put_bytes(chan,words(2,1))
        self.put_bytes(chan+0x80,words(segment,self.index))
        self.w(chan+0x110,8,2)
        self.put_bytes(chan+0x1c0,words(int(closed),2))
        self.put_bytes(segment+0x300,words(self.index&~31,0,0))

    def case(self,mode,tx,hashes,peers,force=False,local=None,order=(),ranks=(),ms=0,
             sample=(2024,60,86399,999999999),draws=(),head=119,index=31,error=False,attached=True):
        self.memory.reset()
        self.events = ''
        self.delays,self.attempts,self.removed,self.owners,self.frees = [],[],[],[],[]
        self.peers,self.index,self.head,self.bump = {},index,head,HEAP
        self.local,self.enabled = None,None
        year,day,secs,nanos = sample
        self.sample = pack('<iII',year*8192+day*16+self.r(0x46be3b+year%400,1),secs,nanos)
        self.put_bytes(CTX,words(TABLE,0,CFG,LOCK)+bytes([local is not None])+ip(local or 0))
        self.put_bytes(CFG,words(2,1,len(order),ADDRS,len(order),ms))
        self.put_bytes(ADDRS,b''.join(bytes([a is not None])+ip(a or 0) for a in order))
        self.put_bytes(LOCK,bytes(0x380))
        self.w(LOCK+0x50,8,int(force))
        self.w(LOCK+0x70,8,int(error))
        self.ring(LOCK+0x30,MAP,[ip(a)+bytes(4)+words(rank) for a,rank in sorted(ranks)],20,head%20,16)
        self.input = (BLOCK if tx is None else 0,BODY if tx is not None or attached else 0)
        self.put_bytes(INPUT,words(*self.input))
        self.put_bytes(BLOCK,words(2,1,len(hashes),KEYS,len(hashes)))
        self.put_bytes(KEYS,b''.join(map(key,hashes)))
        self.tx = bytes.fromhex(tx or '')
        self.digest = keccak256(self.tx) if tx is not None else None
        self.put_bytes(BODY,words(2,1,len(self.tx),BODY+48,len(self.tx)))
        self.put_bytes(BODY+48,self.tx)
        self.put_bytes(TLS,words(RNG))
        self.put_bytes(RNG,words(2,1)+pack('<64I',*(list(draws)+[0]*(64-len(draws))))+words(0))
        self.put_bytes(TABLE,words(2,1,0,10,ROWS,head%10,len(peers)))
        for i,peer in enumerate(peers):
            self.row(i,peer,head%10)
        self.run(RELAY,{x.RDI:CTX,x.RSI:INPUT,x.RDX:mode})
        require(self.r(TABLE+16,1)==self.r(LOCK+16,1)==0 and self.r(CFG,8)==1
                and self.r(BLOCK,8)==self.r(RNG,8)==2,'guards and source owners')
        sent,live = [],[]
        counts = [0]*len(self.owners)
        for conn in self.attempts:
            chan = self.peers[conn]
            segment = chan+0x400
            success = conn not in self.removed
            require(self.r(chan+0x210,8)==int(success) and self.r(chan+0x1c0,8)==1+int(success)
                    and self.r(chan+0x88,8)==self.index+int(success),'channel counts')
            require(self.r(segment+0x310,8)==int(success)<<(self.index%32),'publication bit')
            if success:
                dst = segment+self.index%32*24
                tag = self.owners.index(self.r(dst+16,8))
                counts[tag] += 1
                packed,s,n = unpack('<iII',self.raw(dst,12))
                year,ordinal = packed>>13,(packed>>4)&511
                require(packed&15==self.r(0x46be3b+year%400,1),'packed year flags')
                sent.append([conn,tag,[year,ordinal,s,n]])
        require(counts==[self.r(ptr,8) for ptr in self.owners],'retained references')
        for row in self.contents(TABLE+24,176):
            conn = self.r(row,8)
            require(self.r(row+88,8)==self.peers[conn],'retained row identity')
            queue = [self.raw(a,32).hex() for a in self.contents(row+8,32)]
            index_keys = [self.raw(a,32).hex() for a in self.contents(row+40,32)]
            require(sorted(queue)==index_keys,'digest index agrees')
            live.append([conn,queue])
        return dict(events=self.events,local=self.local,enabled=self.enabled,drawn=self.r(RNG+0x110,8),
                    attempts=self.attempts,sent=sent,removed=self.removed,live=live,delays=self.delays)


class DigestTree(Relay):
    """One internal node and ten valid leaves. Only lookup is exercised."""
    def row(self,index,peer,offset):
        super().row(index,peer,offset)
        require(index==0 and not peer[-1],'tree case')
        slot = ROWS+offset*176+40
        root = DATA+0x1800
        self.root = root
        hashes = sorted(map(key,peer[4]))
        n = len(hashes)
        self.put_bytes(slot,words(NIL,root,1,n))
        self.w(root+0x16a,2,9)
        consumed = 0
        self.ordered = []
        for i in range(10):
            count = (n-9)//10+int(i<(n-9)%10)
            require(5<=count<=11,'occupancy')
            leaf = root+0x200+i*0x180
            self.w(root+0x170+8*i,8,leaf)
            self.put_bytes(leaf,b''.join(hashes[consumed:consumed+count]))
            self.w(leaf+0x16a,2,count)
            self.ordered.extend(leaf+32*j for j in range(count))
            consumed += count
            if i<9:
                self.put_bytes(root+32*i,hashes[consumed])
                self.ordered.append(root+32*i)
                consumed += 1
        require(consumed==n,'tree size')

    def contents(self,addr,stride):
        if self.r(addr,8)==NIL:
            require(self.r(addr+8,8)==self.root and self.r(addr+24,8)==len(self.ordered),'tree')
            return self.ordered
        return super().contents(addr,stride)


class RankTree(Relay):
    """Use a supplied immutable leaf at the tree clone and release boundary."""
    def __init__(self,im):
        super().__init__(im)
        self.calls.update({0x5219820:self.clone,0x52489e0:self.drop})

    def ring(self,addr,ptr,items,cap,head,stride):
        if ptr!=MAP:
            return super().ring(addr,ptr,items,cap,head,stride)
        require(1<=len(items)<=11,'rank leaf')
        self.put_bytes(addr,words(NIL,MAP,0,len(items)))
        self.w(MAP+0x8e,2,len(items))
        for i,item in enumerate(items):
            self.put_bytes(MAP+8+8*i,item[8:])
            self.put_bytes(MAP+0x60+4*i,item[:4])

    def clone(self,m):
        require(m.regs[x.RSI]==MAP and m.regs[x.RDX]==0,'leaf clone')
        self.put_bytes(m.regs[x.RDI],words(MAP,0,self.r(MAP+0x8e,2)))

    def drop(self,m):
        require(self.r(m.regs[x.RDI],8)==MAP,'leaf release')
