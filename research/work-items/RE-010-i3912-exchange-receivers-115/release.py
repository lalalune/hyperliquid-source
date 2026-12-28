"""RE-010 #3912. BB(d) across both Exchange layouts. Bind controlled replies to the two call sites."""
import hashlib
import sys

from held import Held, HERE, LAYOUTS, MAX, OUT, S, SHA, S_SIZE, VOTE, require, words, x

# Comparison and transfer calls, see receivers.log.
CALLS = {
    'A': (0x28d460c, 0x2c70160, 0x28d7368, 0x2bfd360),
    'B': (0x53936ce, 0x55ffc90, 0x5396405, 0x54e9610),
    'C': (0x539e4ee, 0x5600b00, 0x53a1225, 0x54e6510),
}
OLD = [(1, 10), (3, 0), (4, MAX)]


class Release(Held):
    def __init__(self, image, compare, send):
        super().__init__(image)
        for _, a, _, b in CALLS.values():
            if compare:
                self.calls[a] = self.real.hooks[a] = self.check
            if send:
                self.calls[b] = self.real.hooks[b] = self.transfer

    def check(self, m):
        m.memory.put_bytes(m.regs[x.RDI], words(self.result) + bytes(32))

    def transfer(self, m):
        status = 0x1a2 if len(self.sends) % 2 == 0 else 0x154
        m.memory.put_bytes(m.regs[x.RDI], words(status) + bytes(104))

    def step(self, ins):
        cmp_at, cmp_to, call, to = CALLS[self.label]
        m = self.memory
        if ins.va == cmp_at:
            require(ins.target == cmp_to and self.regs[x.RSI] == S and self.regs[x.RDX] == 0, 'comparison')
            self.dest = self.regs[x.RDI]
        if ins.va == cmp_at + 5:
            self.checks.append(m.read(self.dest, 8))
        if ins.va == call:
            require(ins.target == to and self.regs[x.RSI] == S, 'transfer target')
            require(m.bytes_at(self.held, 32) == words(0, 8, 0, 0), 'not empty before call')
            self.dest = self.regs[x.RDI]
            req = self.regs[x.RDX]
            for off, size, expected in ((0, 8, 0), (16, 8, 3), (32, 8, 0), (48, 8, 0), (176, 1, 0)):
                require(m.read(req+off, size) == expected, (self.label, off))
            self.sends.append((m.bytes_at(req+136, 20), m.bytes_at(req+156, 20), m.read(req+40, 8)))
        if ins.va == call + 5:
            self.replies.append(m.read(self.dest, 2))
        return super().step(ins)

    def release(self, label, mode, special, latch, old):
        self.begin()
        self.label = label
        self.result = mode
        self.checks, self.sends, self.replies = [], [], []
        m = self.memory
        off = 0x42f0 if label == 'C' else 0x3780
        data = bytearray(S_SIZE)
        self.held = S + off
        data[off:off+32] = self.ring(old, True)
        data[off+0x5a] = latch
        data[0x4e1c if label == 'C' else 0x42ac] = 1
        data[0x80:0x90] = words(1, special)
        token = bytearray(0x158)
        if mode != 'none':
            token[0x12c] = 1
            token[0x141] = 3 if mode == 'bad' else 0xfe
        if mode != 'empty':
            data[0xa8:0xc0] = words(1, self.alloc_bytes(bytes(token)), 1)
        m.put_bytes(S, bytes(data))
        m.put_bytes(VOTE, words(95, (1 << 63)+4, 0))
        m.put_bytes(OUT, bytes(0x70))
        self.run(LAYOUTS[label][0], {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        require(m.read(OUT, 2) == 0x1a2, 'vote status')
        require(len(self.checks) == 1-latch, 'latch')
        if self.checks == [1]:
            data[off:off+32] = words(0, 8, 0, 0)
            system = bytes([34])*20 if special == 0 else b'\x20' + bytes(19)
            require(self.sends == [(system, bytes([k])*20, v) for k, v in old], 'order')
        else:
            require(not self.sends, 'unexpected send')
        require(m.bytes_at(S, S_SIZE) == data, 'state')
        require(len(self.replies) == len(self.sends), 'missing response')
        return (self.checks[0] if self.checks else '-', ','.join(f'{x:x}' for x in self.replies) or '-',
                self.values(self.held)[0])


def main():
    print(SHA)
    image = x.load_image(expected=SHA)
    rows = ['comparison\ttransfer\tspecial\tlatch\tcount\tresult\treplies\theld']
    for check, send, modes in [(False, False, ['empty', 'none', 'bad']),
                               (True, False, [0, 1, 2]), (True, True, [1])]:
        rig = Release(image, check, send)
        for mode in modes:
            for special in [0, 1]:
                for latch in [0, 1]:
                    for old in [OLD, []]:
                        answers = [rig.release(k, mode, special, latch, old) for k in LAYOUTS]
                        require(len(set(answers)) == 1, answers)
                        rows.append('\t'.join(map(str, [mode, 'mixed' if send else 'native',
                                                       special, latch, len(old), *answers[0]])))
    raw = ('\n'.join(rows) + '\n').encode()
    dst = HERE / 'release.tsv'
    if sys.argv[1:] == ['--write']:
        dst.write_bytes(raw)
    require(dst.read_bytes() == raw, 'release results')
    print(len(rows)-1, 'cases', (len(rows)-1)*3, 'votes', hashlib.sha256(raw).hexdigest())


if __name__ == '__main__':
    main()
