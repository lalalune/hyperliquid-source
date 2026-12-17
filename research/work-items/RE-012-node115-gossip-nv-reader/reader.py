"""Schedule a real #115 broadcast producer on controlled transport edges."""
import sys
from pathlib import Path
from collections import Counter

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / ('RE-012-node115-gossip-nv-' + s)) for s in ('session','channel')]
from consumer import Session, DATA, W, WAKER, RAX, RDI, RSI, RDX, RCX, RSP, R12, words, load_image, SHA256
from bus import Bus, TASK, OUT
from staking_listed_set115 import RBP

ERROR = W+0x6100
OWNER = W+0x6200
DROP_ERROR = 0x700000004
BLOCK = bytes.fromhex((HERE.parent / 'RE-012-node115-gossip-nv-worker' / 'frames.tsv').read_text().splitlines()[-1])
ATOM = {'a':b'\1\1\x75','b':BLOCK,'x':b'\2','v':b'\1\1\xfb\x07\x08'}


class Reader(Bus, Session):
    def __init__(self,im):
        super().__init__(im)
        m = self.machine
        self.normal = self.insn
        m.real.skip.remove(0x5a45860)
        del m.calls[0x5a45860]
        for pc,fn in [(0x5ab5b50,self.decode_error), (0x5aa9050,self.timeout),
                      (0x5c8b7a0,self.peer), (0x5a50650,self.close_stream),
                      (0x5c842e0,self.clock),
                      (0x5a47120,self.cancel_frame),(0x5a462f0,self.cancel_frame)]:
            m.real.skip.add(pc)
            m.calls[pc] = fn
        m.slots[DROP_ERROR] = self.release_error

    def clock(self,m):
        assert m.regs[RDI] == 1
        m.regs[RAX] = 111
        m.regs[RDX] = 123456789
        m.keep_rdx = True

    def runtime(self,m):
        assert m.regs[RDI] == 0x64b8148
        self.memory.put_bytes(OWNER,words(2,1)+bytes(0x300))
        m.regs[RAX] = 0
        m.regs[RDX] = OWNER
        m.keep_rdx = True

    def timeout(self,m):
        assert m.regs[RDI] == 0x4326d0
        ptr = self.memory.read(m.regs[RSI],8)
        assert self.memory.bytes_at(ptr,16) == words(0x93b8f1,13)
        self.result = 'timeout'
        m.regs[RAX] = ERROR

    def frame(self,m):
        ptr = m.regs[RSI]
        assert ptr == W+0x690
        assert self.memory.read(ptr,8) == W
        assert self.memory.read(ptr+8,1) == 0
        assert self.memory.bytes_at(ptr+16,24) == words(0x93b8e0,17,10_000_000)
        assert self.memory.read(W+0x8d8,1) == 0
        assert self.memory.bytes_at(W+0x5d0,16) == words(0x93b8f1,13)
        self.current = self.plan.pop(0)
        self.events.append('read')
        if self.current in 'pt':
            out = words((1<<63)+1)
            self.memory.write(ptr+0x48,1,self.phase)
            self.memory.write(ptr+0x60,8,0)
        else:
            self.memory.write(ptr+0x48,1,1)
            if self.current == 'e':
                self.result = 'frame'
                out = words(1<<63,ERROR,0)
            else:
                data = ATOM[self.current]
                self.memory.put_bytes(DATA, data)
                out = words(len(data),DATA,len(data))
        self.memory.put_bytes(m.regs[RDI],out)

    def deadline(self,m):
        assert m.regs[RSI] == W+0x5f0 and m.regs[RDX] == TASK
        self.events.append('timer')
        m.regs[RAX] = int(self.current != 't')

    def cancel_frame(self,m):
        assert self.phase == 5 and m.regs[RDI] == W + 0x718
        self.events.append('cancel')

    def decode_error(self,m):
        assert self.memory.read(m.regs[RDI],1) == 5
        self.result = 'decode'
        m.regs[RAX] = ERROR

    def failure(self,m):
        Bus.failure(self,m)
        self.events.pop()
        self.result = 'closed'
        m.regs[RAX] = ERROR

    def peer(self,m):
        assert m.regs[RSI] == 9
        self.memory.put_bytes(m.regs[RDI],bytes(32))

    def warn(self,m):
        assert m.regs[RDI] == 0x430cde
        read = self.memory.read
        ptr = read(m.regs[RSI]+32,8)
        assert read(ptr,8) == 0x434e56
        assert read(read(read(ptr+8,8),8),8) == ERROR

    def release_error(self,m):
        assert m.regs[RDI] == ERROR
        self.events.append('error')

    def close_stream(self,m):
        assert m.regs[RDI] == W
        self.events.append('socket')

    def step(self,op):
        if self.mode != 'timed':
            return Bus.step(self,op)
        m = self.machine
        pc = self.pc = op.va
        if pc == 0x5a80a2c:
            self.events.append('arm'+str(m.regs[RAX])+'.'+str(m.regs[RDX] & 0xffffffff))
        if pc == 0x5a80bc5:
            m.regs[RAX] = 2
            return 0x5a80c13
        if pc == 0x5a80cb9:
            assert self.memory.read(W+0x5f0+0x60,8) == 111 + self.seconds
            assert self.memory.read(W+0x5f0+0x68,4) == 123456789
        if pc == 0x5a80de7:
            assert m.regs[RCX] == 10_000_000
            self.events.append('decode')
        if pc == 0x5a80e31:
            # Execute the drop glue, observing both cancellation arms.
            self.events.append('finish')
        if pc == 0x5a4587f and self.memory.read(W+0x6d8,1) == 4:
            # Pending plain header. No nested deadline to destroy.
            self.events.append('cancel')
        if pc == 0x5a458fb:
            assert m.regs[RDI] == W+0x600 and self.memory.read(OWNER,8) == 1
            self.events.append("drop")
        if pc == 0x5a80ef1 and self.memory.read(m.regs[RSP]+0xf0,8) == 0:
            self.rows.append(self.current)
        return self.insn(op)

    def run_plan(self,plan,closed=False,phase=4,seconds=20):
        self.start()
        if closed:
            self.cancel()
        self.phase = phase
        self.seconds = seconds
        self.plan = list(plan)
        self.rows = []
        self.events = []
        self.result = ''
        self.mode = 'timed'
        self.memory.write(W+24,4,9)
        self.memory.put_bytes(ERROR,words(ERROR+8,DROP_ERROR))
        try:
            for _ in range(100):
                val = self.machine.run(0x5a806f0,{RDI:W,RSI:TASK})
                if val & 255 == 0:
                    assert self.memory.read(W+0x918,1) == 1
                    assert self.memory.read(self.shared+0x50,1) == 1
                    assert self.memory.read(self.shared+0x30,8) == len(self.rows)
                    return self.result,''.join(self.rows) or '-',','.join(self.events)
                assert [self.memory.read(W+off,1) for off in (0x918,0x910,0x908,0x902,0x8d9)] == [3]*5
                self.events.append('pending')
        except Exception:
            print('producer',plan,closed,phase,hex(self.pc),self.events[-7:])
            raise
        raise AssertionError('poll limit')


def scenarios():
    for phase in (4,5):
        for initial in ('','p','pp','p'*11):
            for end in 'tex':
                for prefix in ('','a','b','v','aapb','bbppav','ab'*5):
                    yield initial+prefix+end, False, phase
                    yield initial+prefix+'p'+end, False, phase
            for end in 'texabv':
                yield initial+end, True, phase
    for count in (1,2,3,4,7,8,15,16):
        for end in 'tex':
            for body in ('a','b','v','pa','ppb','pppv'):
                yield (body*count)+'p'+end, False, 5


def tables(run,write=False):
    records = ['script\tclosed\tphase\tresult\trows\tevents\n']
    counts = Counter()
    for case in dict.fromkeys(scenarios()):
        script, closed, phase = case
        result, rows, events = run.run_plan(*case)
        assert result
        counts['exit_'+result] += 1
        counts.update(e for e in events.split(',') if e not in ('error','socket'))
        if rows != '-':
            counts['queued'] += len(rows)
        records.append('\t'.join(map(str,(script,int(closed),phase,result,rows,events)))+'\n')
    path = HERE/'decisions.tsv'
    text = ''.join(records)
    if write:
        path.write_text(text)
    assert path.read_text() == text
    return dict(cases=len(records)-1,**counts)


if __name__ == '__main__':
    print(tables(Reader(load_image()),sys.argv[1:] == ['--write']))
