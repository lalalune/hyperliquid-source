"""Retain the #115 frame reader too, stopping at the exact-read polls."""
from reader import (Reader, HERE, W, ERROR, TASK, OWNER, RDI, RSI, RDX, RAX,
                    ATOM, words, load_image, sys)

Q = W+0x690
INNER = OWNER+0x400


class Nested(Reader):
    def __init__(self, im):
        super().__init__(im)
        m = self.machine
        del m.calls[0x5ab4390]
        m.real.skip.remove(0x5ab4390)
        m.real.skip.add(0x5ab3a50)
        m.calls[0x5ab3a50] = self.exact

    def exact(self,m):
        ptr = m.regs[RDI]
        data = self.memory.read(ptr+8,8)
        size = self.memory.read(ptr+16,8)
        assert self.memory.read(ptr,8) == W and m.regs[RSI] == TASK
        self.current = self.plan.pop(0)
        if ptr == Q+0x50:
            self.events.append('header')
            assert size == 5 and self.current in 'hpt'
            if self.current == 'h':
                self.memory.put_bytes(data,b'\0\0\0\3\0')
                m.regs[RAX] = 0
            else:
                m.regs[RAX] = 2
        else:
            self.events.append('body')
            assert ptr == Q+0x1e0 and size == 3 and self.current in 'paeiot'
            if self.current == 'a':
                self.memory.put_bytes(data,ATOM['a'])
                m.regs[RAX] = 0
            elif self.current == 'e':
                self.result = 'frame'
                m.regs[RAX] = 1
                m.regs[RDX] = ERROR
                m.keep_rdx = True
            else:
                m.regs[RAX] = 2

    def runtime(self,m):
        if self.pc == 0x5ab5224:
            assert m.regs[RDI] == 0x64b8148
            self.memory.put_bytes(INNER,words(2,1)+bytes(0x300))
            m.regs[RAX] = 0
            m.regs[RDX] = INNER
            m.keep_rdx = True
            return
        super().runtime(m)

    def deadline(self,m):
        assert m.regs[RDX] == TASK
        if m.regs[RSI] == Q+0x170:
            self.events.append('body_timer')
            m.regs[RAX] = int(self.current not in 'it')
        else:
            assert m.regs[RSI] == W+0x5f0
            self.events.append('outer_timer')
            m.regs[RAX] = int(self.current not in 'ot')

    def timeout(self,m):
        assert m.regs[RDI] == 0x4326d0
        ptr = self.memory.read(m.regs[RSI],8)
        if self.memory.read(ptr,8) == 0x93c5de:
            assert self.memory.read(ptr+8,8) == 14
            self.result = 'body_timeout'
            m.regs[RAX] = ERROR
        else:
            super().timeout(m)

    def release(self,m):
        assert m.regs[RDI] == Q+0x180
        assert self.memory.read(INNER,8) == 1
        self.events.append('drop_inner')

    def cancel_frame(self,m):
        if self.pc == 0x5ab5531:
            assert m.regs[RDI] == Q+0x88
        else:
            super().cancel_frame(m)

    def step(self,op):
        m = self.machine
        if op.va == 0x5ab53a4:
            # Ordinary TLS branch, independent of the outer timeout's budget.
            from staking_listed_set115 import R13
            m.regs[R13] = 2
            return 0x5ab53f0
        if op.va == 0x5ab51d3:
            self.events.append('arm_body'+str(m.regs[RAX])+'.'+str(m.regs[RDX]&0xffffffff))
        return super().step(op)


def nested(run):
    for s in ('t','pt','ht','hi','ho','hpt','hpo','hpe','hat','hapht','phaphe','hpahpo'):
        yield s,run.run_plan(s,False,5)


if __name__ == '__main__':
    for s,row in nested(Nested(load_image())):
        print(s,row)
