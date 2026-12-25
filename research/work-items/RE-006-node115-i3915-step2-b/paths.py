"""Offline differential of the spot removal callers. No native target execution."""
import struct
import x86_115 as x
from x86_115 import RAX, RDI, RSI, RDX, RCX, R8, R9, RSP

DIRECT = dict(orphan=0x58e5b60, detach=0x58e6f10, unparent=0x58e5510,
              entry=0x4dc18a0, ensure=0x4da7880, ensure_active=0x4da48b0,
              remove_waiting=0x4dde1c0, remove_id=0x4e37a10, search=0x57f3ce0,
              refresh=0x518e690, unlink=0x58dfbc0, remove_level=0x4dded40,
              level_drop=0x5946f70, slot_row=0x58eb380, waiting_row=0x58eeb20,
              clone_rows=0x5b45a00, remove_active=0x51d5010,
              count_large=0x5913b20, count_small=0x5913430,
              event_drop=0x5948db0, row_drop=0x5953470, terms_drop=0x5957f70,
              _Unwind_Resume=0x63f0a50, grow=0x5962310)
# Only the object has separate out-of-line slot and waiting cleanups.
EXTRA = dict(slot_drop=0x7000100, waiting_drop=0x7000200)
GOT = dict(memmove=0x64df568, memcmp=0x64dfb50, forget_client=0x64e5a40, release=0x64e5a50, memcpy=0x64df508,
           _rjem_malloc=0x64df480, _rjem_sdallocx=0x64df4a0, grow=0x64e4f88,
           handle_error=0x64df498, unwrap_failed=0x64df6a0, panic_in_cleanup=0x64df4c0)
DEST = dict(memmove=0x7001100, memcmp=0x7001200, forget_client=0x434dca0, release=0x3c0daf0, memcpy=0x7001000,
            _rjem_malloc=0x6355830, _rjem_sdallocx=0x635de30, grow=0x5962310,
            handle_error=0x141e264, unwrap_failed=0x1680c30, panic_in_cleanup=0x1680cab)
REAL = {DIRECT[k] for k in ('clone_rows','search','unlink','refresh','entry','ensure',
                            'ensure_active','remove_waiting','remove_active')}
REAL.update({0x57f7bd0,0x57fbf50,0x580f770,0x4d2fe70,0x4d1ba20})
FLAT_LEVEL = {DIRECT['remove_level'],0x5811830}
STARTS = dict(large=0x58e1400, small=0x58e1f40)
B, C, U, S, EV, ROWS, V, BUF, LEGS, CLONE, USERS, TREE, NEW, ACTIVE, WAIT = [
    x.HEAP_BASE + i*0x4000 for i in range(15)]
ID, ASSET, EXTRA_WORD = 0x221122113311, 10123, 0x1122334455667788
USER, PEER, TIME = bytes(range(20)), bytes(range(41, 61)), bytes(range(80, 92))
MIN, MAX = 1 << 63, (1 << 64)-1
EVENT = 0x2c8
INDEX = 1
SLOT = S + INDEX*0x110
# Nonuniform bytes, making partial copies and off-by-one reads visible.
ROW = bytes((i*13+7) % 256 for i in range(168))
PAYLOAD = bytes((i*43+11) % 256 for i in range(128))
RATES = dict(large=x.to_bits(0.25), small=x.to_bits(0.625))


class Stop(Exception):
    pass


class Replay(x.Machine):
    def __init__(self, image, name, code):
        super().__init__(image)
        self.base, self.name, self.code = STARTS[name], name, code
        self.real = REAL
        for key, dest in DIRECT.items():
            self.calls[dest] = lambda _, k=key: self.boundary(k)
        for key, slot in GOT.items():
            self.memory.statics[slot] = DEST[key]
            self.slots[DEST[key]] = lambda _, k=key: self.boundary(k)

    def read_code(self, va, n):
        offset = va - self.base
        if 0 <= offset < len(self.code):
            return self.code[offset:offset+n]
        return super().read_code(va, n)

    def step(self, row):
        if row.va == self.after_unlink and self.probe:
            # Perturb ONLY the already-returned value. The saved slot and
            # book aggregate remain unchanged, isolating the two data sources.
            offset, width, value = self.probe
            self.memory.write(self.return_slot + offset, width, value)
            self.original = self.memory.bytes_at(self.return_slot,272)
            self.probed = True
        if row.op == 'call' and row.target in self.real:
            r, m = self.regs, self.memory
            if row.target == DIRECT['unlink']:
                self.after_unlink, self.return_slot = row.next, r[RDI]
                lv = m.read(r[RSP], 8)
                assert (r[RSI], r[RDX], r[RCX], r[R8], r[R9], lv) == (
                    B+128, INDEX, ASSET, EV, B+0x118, self.level)
                self.log.append(['unlink', lv])
            elif row.target == DIRECT['search']:
                assert r[RDI] == self.owner and m.read(r[RSI], 8) == self.key
                self.log.append(['search', self.key])
            elif row.target == DIRECT['clone_rows']:
                assert m.read(r[RSI], 8) == self.capacity
                self.log.append(['clone_rows'])
            elif row.target in DIRECT.values():
                role = next(k for k,v in DIRECT.items() if v==row.target)
                self.boundary(role, observe=True)
        return super().step(row)

    def boundary(self, key, observe=False):
        m, r = self.memory, self.regs
        a, b, c, d, e, f = [r[i] for i in (RDI, RSI, RDX, RCX, R8, R9)]
        if not observe:
            r[RAX] = x.POISON
        user = lambda p: m.bytes_at(p,20) == USER
        length = m.read(EV+16, 8)
        if key == 'memcmp':
            assert c == 20
            u, v = m.bytes_at(a,c), m.bytes_at(b,c)
            r[RAX] = ((u>v)-(u<v)) & MAX
            return
        if key in ('memcpy','memmove'):
            assert c <= EVENT
            m.copy(a, b, c)
            r[RAX] = a
            return
        args = []
        if key in ('orphan','detach','unparent','forget_client'):
            assert a == B + (56 if key == 'forget_client' else 0) and user(b) and c == ID
        elif key == 'entry':
            assert b == B+0xe8 and user(c)
            self.entry = a
        elif key in ('ensure', 'ensure_active'):
            assert a == self.entry
            if key == 'ensure_active':
                assert user(b) and m.read(c, 8) == INDEX
        elif key == 'remove_waiting':
            assert b == USERS+32 and m.read(c, 8) == ID
        elif key == 'remove_id':
            assert a == B and m.read(b, 8) == ID
            r[RAX] = int(self.case != 'missing')
            r[RDX] = 2 if self.case == 'bound' else INDEX
            self.keep_rdx = True
        elif key == 'refresh':
            assert a == self.level and a and m.bytes_at(b,12) == TIME and c == B+128
            assert r_bits(self.xmm[0]) == RATES[self.name]
            args = [a, r_bits(self.xmm[0])]
        elif key == 'remove_level':
            assert b == self.owner and m.read(c,8) == self.key
            if not observe:
                # The tree removal helper is outside this projection.
                assert self.case == 'tree'
                m.copy(a,self.level,128)
            args = [b, self.key]
        elif key == 'level_drop':
            assert m.read(a,8) == 0
        elif key in ('waiting_row','slot_row'):
            assert b == B
            if key == 'waiting_row':
                assert user(d) and e == ID and f == C+144
                assert m.bytes_at(c,216) == m.bytes_at(V,216)
            else:
                assert d == C+144 and m.bytes_at(c,272) == self.original
                m.write(a+168,8,0)
            m.put_bytes(a,ROW)
        elif key == '_rjem_malloc':
            assert self.n and a == self.n*32
            r[RAX] = 0 if self.fail else CLONE
            args = [a]
        elif key == '_rjem_sdallocx':
            assert (a,b,c) == (LEGS,self.capacity*32,0)
            args = [a,b]
        elif key == 'grow':
            assert a == EV and length == m.read(EV,8)
            m.copy(NEW, m.read(EV+8,8), length*EVENT)
            m.put_bytes(EV, struct.pack('<QQ', 4, NEW))
        elif key == 'remove_active':
            assert a == USERS+64 and m.read(b,8) == INDEX
            args = [self.active]
        elif key.startswith('count_'):
            assert key == 'count_'+self.name and a == C and user(b) and c == ASSET
            args = [d]
        elif key == 'release':
            assert a == C+128 and user(b) and c == ASSET
            args = [d & 255,e,f]
        elif key == 'handle_error':
            self.log.append([key, length, a, b])
            raise Stop(key)
        elif key == 'unwrap_failed':
            assert b == 43
            self.log.append([key, length])
            raise Stop(key)
        else:
            raise AssertionError(key)
        self.log.append([key,length,*args])

    def fixture(self, case, n, side, px, active, code, reason, event_capacity=4, fail=False, reserved=True, probe=None):
        self.probe, self.after_unlink, self.probed = probe, None, False
        self.seen.clear()
        self.steps = 0
        self.unsupported_flags.clear()
        self.log = []
        self.case, self.n, self.active, self.fail = case, n, active, fail
        self.waiting = case in ('long', 'short')
        self.capacity = MIN if n is None else n+2 if reserved else n
        self.owner, self.key = B+168+32*side, (px if side else -px) & MAX
        self.level = 0
        m = self.memory
        m.reset(used=0x40000)
        self.real = REAL if case.startswith("tree") else REAL | FLAT_LEVEL
        def words(p, *vs):
            m.put_bytes(p, struct.pack('<'+'Q'*len(vs), *[v & MAX for v in vs]))
        m.put_bytes(U,USER)
        m.put_bytes(C+96,TIME)
        words(C+0x15c8,RATES['large'])
        words(C+0xa58,RATES['small'])
        words(B+128,2,S,2,2,2)
        m.put_bytes(S,bytes(272))
        words(B+0xe8,1,USERS-24,0,1)
        m.put_bytes(USERS-24,USER)
        words(USERS+32,2,WAIT,1,int(self.waiting))
        words(USERS+64,ACTIVE,0,1+int(active))
        words(ACTIVE,0,0,INDEX)
        m.write(ACTIVE+0x62,2,1+int(active))
        words(B+0x110,ASSET,50)
        m.put_bytes(BUF,bytes([0x73])*EVENT)
        words(EV,event_capacity,BUF,1)
        m.put_bytes(LEGS,PAYLOAD)
        m.put_bytes(SLOT,bytes(272))
        m.put_bytes(V,bytes(216))
        words(SLOT,2 if case == 'vacant' else 0)
        words(SLOT+0xe0,37,47,ID)
        m.put_bytes(SLOT+0xf8,USER)
        # Make the nonselected waiting offset distinguishable.
        p = V if self.waiting else SLOT+0x20
        if case == 'short':
            words(p,2)
            p += 8
        words(p,1 if side else 0)
        words(p+48,0,8,0)
        words(p+72,code,0x3456)
        words(p+88,self.capacity,LEGS if self.capacity else 8,n or 0,EXTRA_WORD)
        m.put_bytes(p+120,PEER)
        words(p+144,px)
        m.write(p+178,1,side)
        words(WAIT+224,ID)
        m.copy(WAIT+232,V,216)
        if case=='survivor':
            words(S+16,1,INDEX)
            words(SLOT,1,0)
        self.original = m.bytes_at(SLOT,272)
        if case.startswith('tree'):
            root = TREE if case != 'tree_empty' else 0
            words(self.owner,MIN,root,0,int(bool(root)))
            m.write(TREE+0x5e2,2,1)
            words(TREE+0x588,self.key + (1 if case == 'tree_miss' else 0))
            if case == 'tree':
                self.level = TREE
        else:
            # Head 3, logical index 1 wraps to physical 0.
            words(self.owner,4,ROWS,3,2)
            words(ROWS+136*3,self.key-1)
            words(ROWS,self.key + (1 if case == 'miss' else 0))
            if case != 'miss':
                self.level = ROWS+8
        if self.level:
            m.put_bytes(self.level,bytes(128))
            words(self.level,1,0 if case=="survivor" else INDEX,1,INDEX,0,0)
            words(self.level+112,38 if case=="survivor" else 37,2 if case=="survivor" else 1)
        try:
            returned = self.run(self.base,{RDI:B, RSI:ID, RDX:U, RCX:C, R8:EV, R9:reason}) & 255
        except Stop as stop:
            returned = str(stop)
        assert self.probed == bool(probe)
        length, out = m.read(EV+16,8), m.read(EV+8,8)
        assert m.bytes_at(out,EVENT) == bytes([0x73])*EVENT
        result = dict(returned=returned, length=length, trace=self.log, total=m.read(B+0x118,8),
                      slab=[m.read(B+j,8) for j in (0x98,0xa0)]+[m.read(SLOT,8)])
        result["user"] = [m.read(USERS+i,8) for i in (48,56,80)] + [m.read(ACTIVE+0x62,2)]
        result["level_count"] = m.read(self.owner+24,8)
        if case=='survivor':
            result["survivor"]=[m.read(S+16,8)] + [m.read(self.level+i,8) for i in (16,24,112,120)]
        if not self.waiting and length > 1:
            diff = out+EVENT
            assert (m.read(diff,8), m.read(diff+8,8)) == (2,3)
            result['diff'] = m.bytes_at(diff+32,45).hex()
        if returned == 1:
            q = out+(length-1)*EVENT
            assert m.read(q,8) == 3 and m.read(q+8,8) == MIN and m.bytes_at(q+16,168) == ROW
            assert m.bytes_at(q+240,33) == TIME+USER+bytes([reason])
            cap = m.read(q+184,8)
            assert cap == (MIN if n is None else n)
            event = dict(row=ROW.hex(), clock_user_reason=m.bytes_at(q+240,33).hex(), cap=cap)
            if n is not None:
                ptr = m.read(q+192,8)
                assert ptr == (CLONE if n else 8) and m.read(q+200,8) == n
                assert m.bytes_at(q+216,20) == PEER
                m.put_bytes(LEGS, bytes(128))
                if n:
                    assert m.bytes_at(ptr,n*32) == PAYLOAD[:n*32]
                event.update(fields=m.bytes_at(q+192,44).hex(), extra=m.read(q+208,8),
                             rows=m.bytes_at(ptr,n*32).hex() if n else '')
            result['event'] = event
        if case == 'tree':
            # The fixture models the transfer, not the new tree contents.
            del result["level_count"]
        return result


def r_bits(word):
    return word & MAX
