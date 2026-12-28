"""ClientBlocks attachment wire lengths through both RPC directions."""
import hashlib
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
prior = HERE.parent / 'attachment-unwind'
if hashlib.sha256((prior/'probe.py').read_bytes()).hexdigest() != (
        'ea371692da95d145f257d4f4914cd3bcfea2b35cfb75a5a09548f7d53aa30d95'):
    raise ValueError('unexpected attachment model')
sys.path.insert(0, str(prior))
from probe import machine, HEAD, HASH, base, require, RDI, RSI, RDX
from compare import RAX

FOLLOW = bytes(3)
HEADER = HEAD + b'\1' + HASH


def exercise(m, n, body, budget):
    # The prior allocator only supports 3 bytes. Use a disjoint heap page.
    run = m.run
    events = []

    def alloc(vm):
        require(vm.regs[RDI] == 1 and vm.regs[RSI] == n and 0 < n <= 256, 'size')
        vm.regs[RAX] = base.HEAP_BASE + 0x10000
        events.append('allocate')

    def wrapped(entry, args, stack=()):
        if entry == base.READ:
            m.slots[0x6355900] = alloc
            copy = m.slots[base.MEMCPY]

            def transfer(vm):
                if vm.regs[RDX]:
                    copy(vm)
                else:
                    require(n == 0 and vm.regs[RDI] == 1, 'empty destination')
                    events.append('zero-copy-call')
                    vm.regs[RAX] = vm.regs[RDI]

            m.slots[base.MEMCPY] = transfer
        return run(entry, args, stack)

    with patch.object(m, 'run', wrapped):
        row = base.observe(m, body, budget).strip()
    return row, events


def record(name, lines):
    path = HERE/name
    data = '\n'.join(lines)+'\n'
    if sys.argv[1:] == ['--record']:
        path.write_text(data, encoding="utf-8")
    else:
        require(data == path.read_text(encoding="utf-8"), name)


def main():
    m = machine()
    rows = ['size\tinput\tlimit\tcharged\tleft\tresult\tencoded\tevent']
    follow = base.observe(m, FOLLOW, 16).strip()
    require(follow.split('\t')[2:] == ['16','0','clients:0', FOLLOW.hex()], follow)
    changed = 0
    controls = []
    for n in (0, 1, 7, 8, 249, 250, 251, 252, 255, 256):
        data = bytes(range(n))
        widths = [bytes([tag])+n.to_bytes(width, 'little')
                  for tag, width in [(251,2), (252,4), (253,8)]]
        if n <= 250:
            widths.insert(0, bytes([n]))
        canonical = HEADER + widths[0] + data
        for field in widths:
            body = HEADER + field + data + FOLLOW
            cost = 254+n
            row, events = exercise(m, n, body, cost)
            require(row.split('\t')[2:] == [str(cost),'3','clients:1',canonical.hex()], row)
            require(events == ['allocate' if n else 'zero-copy-call'], events)
            corrupt = canonical[:108] + b"\xff" + canonical[109:]
            bad = base.observe(m, corrupt, cost).strip().split("\t")
            require(bad[2:] == ["254",str(len(corrupt)-(109 if len(corrupt)<117 else 108)),"integer:3:12" if len(corrupt)-109 < 8 else "integer:2:12","-"],bad)
            controls.append("\t".join(bad))
            changed += field != widths[0]
            rows.append(f'{n}\t{row}\t{events[0]}')
            if n:
                row, events = exercise(m, n, body, cost-1)
                require(row.split('\t')[2:] == [str(cost),str(n+3),'limit','-'], row)
                require(not events, events)
                rows.append(f'{n}\t{row}\t-')
    record('vectors.tsv', rows)
    record('corrupt.tsv', controls)
    native = [base.DIGEST, 'following reply '+follow]
    for entry in (base.READ, base.WRITE, 0x5824b60, 0x4fb65f0, 0x5b56e10, 0x5821250, 0x5822910):
        a,b = m.image.exact_fde(entry)
        require(a in m.seen, hex(a))
        native.append(f'FDE {a:#x} {b:#x} '+hashlib.sha256(m.read_code(a,b-a)).hexdigest())
        for pc in sorted(p for p in m.seen if a <= p < b):
            i = m.cache[pc]
            if entry in (0x5b56e10, 0x5821250, 0x5822910) or i.op in ('call','ret') or pc == 0x5824c16:
                native.append(f'{pc:#x} {i.op} {m.read_code(pc,i.size).hex()}')
    record('native.txt', native)
    print('RE-012 #115', base.DIGEST, len(rows)-1, 'vectors', changed, 'shortened', '36 marker corruptions checked')


if __name__ == '__main__':
    main()
