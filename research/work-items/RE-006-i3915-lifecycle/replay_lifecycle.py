"""RE-006 #3915. Whole #115 calls and observations at the Book boundary."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-i3915-trigger-activation'))
import replay_activate as activation
from modify_scenarios import m, p, C1, C2

x, r, require = activation.x, activation.r, activation.require
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
USERS = 'ABCDE'
ENTRY = (r.OP, r.CANCEL, 0x555D440, activation.ACTIVATE)
BODY = ENTRY + (0x58F9900, r.INSERT, 0x5911DD0, 0x44875A0, 0x447FE90, 0x58E2A80,
                0x58DFF20, 0x58DF360, 0x4DC5EB0, 0x4DA81B0, 0x5B7F350, 0x5192060, 0x44895F0)


def cases():
    for side in (0, 1):
        other = 1-side
        sign = 1 if side else -1
        worse = 50000 + 5*sign
        better = 50000 - 5*sign
        yield f'owner_{side}', [
            'activate B 777', p('A', side, 50000, 500), p('B', other, 50000, 500),
            'activate B 777', 'activate A 777', 'activate C 777',
            p('C', other, 50000, 500, 1), 'activate C 777',
        ]
        yield f'compatible_{side}', [
            p('A', side, 50000, 800, cid=C1), p('B', side, 50000, 500, cid=C1),
            m('A', 100, other, 50000, 300, a=1), m('A', 100, side, 50000, 300, ro=1, a=1),
            m('A', 100, other, 50000, 300, 0), m('A', 100, side, 50000, 300, 0, ro=1),
            m('C', 100, other, 50000, 300, 0), m('A', 777, side, 50000, 300, 0),
            'clock 27 125000000', m('A', 100, side, 50000, 300, cid=C2, a=1),
            p('C', other, 50000, 650), p('D', other, better, 500),
            m('D', 104, other, 50000, 500, a=1), p('A', side, 50000, 600, 0),
            'cancel A 105', 'cancel D 105', 'cancel D 105',
        ]
        yield f'replace_rejection_{side}', [
            p('A', side, 50000, 500), p('B', other, better, 300, cid=C1),
            m('B', 101, other, 50000, 500, 0, cid=C2, a=1),
            p('B', other, better, 300), m('B', 103, other, better, 500, 1, a=1),
            p('B', other, better, 300), m('B', 105, other, better, 50000, 2, a=1),
            'cancel B 105', p('B', other, better, 500), p('C', other, better, 500),
        ]
        yield f'reduce_{side}', [
            p('A', side, 50000, 1000), p('B', other, 50000, 1000),
            p('B', side, worse, 500, ro=1, cid=C1), p('B', side, 50000, 800, ro=1, cid=C1),
            p('B', side, worse, 900, ro=1, cid=C2), 'cancel B 103',
            m('B', 104, side, 50000, 300, 0, ro=0, a=1),
            m('B', 104, side, 50000, 300, 0, ro=1, a=1),
            p('B', side, worse, 1000, ro=1), p('C', other, worse, 700),
            p('D', other, worse, 500), 'cancel B 106',
        ]
        yield f'both_lists_{side}', [
            p('A', side, 50000, 500), p('B', side, 50000, 500), p('A', side, 50000, 500),
            p('C', side, 50000, 500), p('D', side, 50000, 500),
            'cash B 100', 'cash C 500000', p('A', other, 50000, 1250),
            p('E', other, 50000, 450), p('D', other, 50000, 450),
            p('A', other, 50000, 450), p('E', other, 50000, 450),
        ]
        yield f'limits_{side}', [
            p('A', side, 50000, 500), p('B', side, 50000, 500), p('C', side, 50000, 500),
            'cash B 500000', 'cash A 100', p('A', other, 50000, 1250),
            'cash A 100000000', 'cash D 1250000', p('D', other, 50000, 1100, 1),
            p('E', other, 50000, 400), p('A', other, 50000, 400),
        ]
        yield f'reserve_{side}', [
            p('A', side, 50000, 500), p('B', other, worse, 50500),
            p('C', other, 50000, 50500), 'activate C 777',
            p('D', side, 50000, 500), p('D', other, 50000, 50500),
            p('E', side, 50000, 500), 'cash E 100', p('A', other, 50000, 800),
        ]
        # Deliberately stale maker positions after admission. Scale the
        # 0/4/3 vs 10-lot integration test by 50 to pass entry notional.
        yield f'stale_{side}', [
            p('E', side, 50000, 2000), p('A', other, 50000, 1000), p('B', other, 50000, 1000),
            p('A', side, 50000, 500, ro=1), p('B', side, 50000, 500, ro=1),
            p('C', side, 50000, 500), 'cash C 375000', 'position A 0',
            f'position B {sign*200}', p('D', other, 50000, 1000),
        ]
        yield f'growth_{side}', [
            *(p('ABCD'[n%4], side, 50000, 300+n) for n in range(10)),
            'cancel C 102', 'cancel A 100', 'cancel B 109', 'cancel B 104',
            p('A', side, 50000, 313), p('A', side, 50000, 314),
            p('E', other, 50000, 1500), p('B', side, 50000, 510),
            m('A', 110, side, 50000, 300, 0, a=1), p('E', other, 50000, 5000, 1),
            'cancel E 111', p('B', other, 50000, 520),
        ]


def line(*fields):
    return ' '.join(map(str, fields))


class World(activation.ActivateWorld):
    """Observe engine returns before the caller consumes their records."""

    def step(self, insn):
        va, regs = insn.va, self.regs
        if va == r.INSERT:
            require(self.q(regs[x.RSP]) == 0x58FCDD3, 'placement caller')
            self.result = regs[x.RDI]
            self.journal = self.q(regs[x.RSP] + 8)
            require(self.q(self.journal + 16) == 0, 'fresh insert journal')
        elif va in (0x59120CE, 0x59121B0):
            maker = va == 0x59120CE
            sp = regs[x.RSP]
            addr = regs[x.RBP] + 0xf8 if maker else regs[x.R13] + 0x60
            candidate = self.q(sp + 0x28) if maker else regs[x.R15]
            self.queries.append(line('max', self.name(self.b(addr, 20)), self.u(sp + 0x17, 1) ^ maker,
                                     self.q(sp + 0x20), candidate, regs[x.RAX]))
            if not maker and regs[x.RAX] < candidate:
                self.limited = True
        elif va == 0x5903118:
            # The successful step has supplied the 0x278-byte fill. Observe
            # its fields before the sweep copies it and advances to a maker.
            require(regs[x.RDX] == 0x278, 'unexpected fill width')
            a = regs[x.R12]
            side = self.u(a + 0x274, 1)
            require(side < 2, 'settled side')
            taker = self.name(self.b(a + 0xf8 + side*0x120, 20))
            maker = self.name(self.b(a + 0xf8 + (1-side)*0x120, 20))
            self.queries.append(line('settled', taker, maker, side, self.q(a+0x240), self.q(a+0x250)))
        elif va == 0x5903D7B:
            self.reserve_args = regs[x.RCX]
            self.reserve_out = regs[x.RDI]
        elif va == 0x5903D81:
            a = self.reserve_args
            raw = self.q(self.reserve_out) ^ r.LIMIT
            require(raw in (3, 27), 'unclassified reserve result')
            self.denied = raw == 3
            self.queries.append(line('reserve', self.name(self.b(a + 0x18, 20)), self.u(a + 0x2c, 1),
                                     self.q(a + 0x10), self.q(a), self.q(a + 8), self.u(a + 0x2d, 1), raw))
        elif va == 0x59042ED:
            self.prior = self.q(regs[x.RSP] + 0x600)
        elif va == 0x58FCDD3:
            self.read_insert()
            if self.denied:
                require(self.prior == len(self.trade_rows), 'reservation failure prior fill count')
        elif va == 0x58E2A80:
            self.unlinks.append((regs[x.RSI], regs[x.R9] & 255))
        return super().step(insn)

    def owner_map(self, at):
        """0x30-byte rows: 20-byte key, 4 padding bytes, 24-byte Vec<oid>."""
        cap, _, head, n = (self.q(at + 8*i) for i in range(4))
        require(n <= cap < 64 and (head < cap or head == 0), 'ring metadata')
        rows = []
        if n:
            self.raw_maps.append(dict(header=self.b(at, 32).hex(), rows=[]))
        for a in self.ring_rows(at, 0x30):
            who = self.b(a, 20)
            size = self.q(a + 0x28)
            require(0 < size <= self.q(a + 0x18) < 128, 'OID vec bounds')
            ids = [str(self.q(self.q(a + 0x20) + 8*i)) for i in range(size)]
            self.raw_maps[-1]['rows'].append([self.b(a, 0x30).hex(), self.b(self.q(a+0x20), 8*size).hex()])
            rows.append((who, ','.join(ids)))
        require([u for u, _ in rows] == sorted({u for u, _ in rows}), 'map keys')
        return [cap, head, n], ' '.join(self.name(u) + ':' + ids for u, ids in rows) or '-'

    def events(self, ev, fills=(), fills_raw=()):
        # The earlier printer assumes map length <= 1. Keep its other checks
        # and decode the final tag 10 independently from the unmodified bytes.
        ptr, n = self.q(ev + 8), self.q(ev + 16)
        # Keep the actual bytes behind the older tag-2 field projection.
        self.raw_changes.extend(self.b(ptr+i*0x2b8, 77).hex() for i in range(n)
                                if self.q(ptr+i*0x2b8) == 2)
        if not n or self.q(ptr + (n-1)*0x2b8) != 10:
            return super().events(ev, fills, fills_raw)
        payload = ptr + (n-1)*0x2b8 + 8
        prefix = self.new(24)
        self.words(prefix, self.q(ev), ptr, n-1)
        out, tags = super().events(prefix, fills, fills_raw)
        require(10 not in tags, 'single tag 10')
        meta, owners = self.owner_map(payload)
        require(owners == self.removal_map, 'tag 10 repeats engine removal map')
        require(self.b(payload + 0x38, 0xf0) == self.last_order, 'tag 10 repeats order')
        require([self.q(payload+i) for i in (32, 40, 48)] == [0, 3, 0], 'tag 10 tail')
        self.maps['event'] = meta
        return out + ['event open ' + owners], tags + [10]

    def read_insert(self):
        res = self.result
        if self.q(res) == r.LIMIT:
            reason = self.q(res + 8) ^ r.LIMIT
            if reason == 6:
                self.reply = line('alo', self.q(res + 16), self.q(res + 24))
            elif reason == 8:
                self.reply = 'ioc-reject'
            elif reason == 3:
                require(self.limited ^ self.denied, 'capacity error source')
                self.reply = 'rest-reject' if self.denied else 'trade-reject'
            else:
                raise AssertionError(f'unsampled rejection {reason}')
            return
        self.maps['engine'], self.removal_map = self.owner_map(res + 0x18)
        filled = 0
        for j in range(self.q(res + 16)):
            a = self.q(res + 8) + 0x278*j
            side = self.u(a + 0x274, 1)
            taker, maker = a + side*0x120, a + (1-side)*0x120
            px, size = self.q(a + 0x240), self.q(a + 0x250)
            require(side < 2 and px*size == self.q(a + 0x258), 'fill notional')
            self.trade_rows.append(line('fill', self.name(self.b(taker + 0xf8, 20)), self.q(taker + 0xf0),
                                   self.name(self.b(maker + 0xf8, 20)), self.q(maker + 0xf0),
                                   side, px, size))
            filled += size
        receipts = [row for row in self.queries if row.startswith('settled ')]
        require(receipts == [line('settled', f[1], f[3], *f[5:])
                             for f in map(str.split, self.trade_rows)], 'fill receipt order')
        oid = self.q(res + 0x38)
        require(oid == self.before, 'accepted order ID')
        if self.u(res + 0x51, 1):
            self.reply = line('rest', oid, self.size-filled)
        elif self.size == filled:
            self.reply = 'filled'
        else:
            kind = 'rest-limit' if self.denied else 'trade-limit' if self.limited else 'ioc'
            self.reply = line(kind, filled, self.size-filled)
        for j in range(self.q(self.journal + 16)):
            event = self.q(self.journal + 8) + j*0x2b8
            if self.q(event) == 3 and self.q(event + 8) == r.LIMIT:
                d = event + 16
                code = self.u(d + 0x100, 1)
                require(code in (1, 5, 9, 10), 'closed status')
                if code != 1:
                    self.cancels.append(line('removed', self.q(d + 0x70), code))

    def book_state(self, full):
        book = self.B
        slab, n, live = self.q(book + 0x88), self.q(book + 0x90), self.q(book + 0x98)
        # super().state() has checked both directions, all totals, map keys
        # and the terminating free chain. Also require each mapped slot.
        rows = {self.q(a + 16): self.q(a + 8) for a in self.index_rows(book, 24)}
        require(len(rows) == live, 'one entry for each live slot')
        require(all(i < n and self.q(slab + 0x110*i + 0xf0) == oid
                    for i, oid in rows.items()), 'mapped slot identity')
        free, at = [], self.q(book + 0xa0)
        for _ in range(n-live):
            require(at < n and at not in rows and at not in free, 'free chain')
            free.append(at)
            at = self.q(slab + 0x110*at + 8)
        require(at == n, 'slab extent')
        self.slab = dict(cap=self.q(book + 0x80), length=n, free=free)
        out = [line('book', self.q(book + 0x108), self.q(book + 0x118), live),
               line('slots', *(f'{i}:{rows[i]}' for i in sorted(rows))),
               line('free', *free, n)]
        out.extend(s for s in full if s.startswith(('client ', 'level ', 'reduce ')))
        owners = [self.name(self.b(a, 20)) for a in self.ring_rows(book + 0xe8, 0x70)]
        out.append(line('owners', *owners))
        positions = {}
        for a in self.index_rows(self.CH + 0x60, 0x98):
            u = self.name(self.b(a + 0x80, 20))
            positions[u] = sum(self.s(p + 0x18) for p in self.ring_rows(a, 72))
        out.append(line('positions', *(positions[c] for c in USERS)))
        return out

    def run_op(self, op):
        f = op.split()
        self.before = self.q(self.S + 0x38)
        self.unlinks, self.queries, self.cancels, self.trade_rows = [], [], [], []
        self.denied = self.limited = False
        self.maps = {}
        self.raw_changes, self.raw_maps = [], []
        self.prior = self.reply = self.removal_map = None
        self.size = int(f[4] if f[0] == 'place' else f[5]) if f[0] in ('place', 'modify') else 0
        if f[0] in ('cash', 'position'):
            a, = [a for a in self.index_rows(self.CH + 0x60, 0x98)
                  if self.b(a + 0x80, 20) == r.USERS[f[1]]]
            if f[0] == 'cash':
                self.words(a + 0x48, int(f[2]))
            else:
                pos, = self.ring_rows(a, 72)
                require(abs(self.s(pos + 0x18)) == 1000, 'precondition for stale maker')
                self.words(pos + 0x18, int(f[2]) & r.M)
            return [], []
        full = self.transact(op)
        if not full:
            require(f[0] == 'clock', 'no result')
            return [], []
        outer = full[0].split()
        if f[0] == 'modify':
            require(outer[2] in ('0x3b', '0x3c', '0x3d', '0x1a2'), 'modify result')
            self.reply = line(outer[2], self.reply) if self.reply else outer[2]
        elif f[0] in ('cancel', 'activate'):
            self.reply = ' '.join(outer[1:])
        require(self.reply is not None, 'engine reply observed')
        direct = self.queries + ['reply ' + self.reply] + self.trade_rows + self.cancels
        # On rejection there is no InsertOutcome even when makers were removed.
        direct += self.book_state(full)
        return full, direct


def run(image, name, ops, world=None):
    w = World(image) if world is None else world
    w.build([r.USERS[c] for c in USERS])
    header = line('scenario', name, USERS, w.cash, 0)
    full, direct, raw = [header], [header], []
    for op in ops:
        try:
            output, projection = w.run_op(op)
        except Exception as exc:
            raise RuntimeError(f'{name} {op}: {exc}') from exc
        full.extend(['> ' + op, *output])
        direct.extend([line('>', w.before, op), *projection])
        if output:
            require(len(w.raw_changes) == sum(s.startswith('change ') for s in output), 'raw change count')
            raw.append(dict(op=op, reply=output[0], unlink=w.unlinks, map=w.removal_map,
                            layout=w.maps, slab=w.slab, denied_prior_fills=w.prior,
                            changes=w.raw_changes, nonempty_maps=w.raw_maps))
    require(not w.logs and not w.tail_exceptions, 'diagnostic or unexpected event')
    return w, direct, full, raw


def records(image, seen, instructions, actions, stubs, hits):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = {}
    for start in BODY + (0x5905CF0,):
        lo, hi = image.exact_fde(start)
        off = image.offset(lo)
        require(image.offset(hi-1) == off+hi-lo-1, 'FDE mapping')
        require((lo in seen) == (start != 0x5905CF0), 'unexpected FDE visit')
        bodies[hex(lo)] = dict(end=hex(hi), offset=hex(off), length=hi-lo,
                               sha256=sha256(image.blob[off:off+hi-lo]).hexdigest(),
                               visited=sum(lo <= a < hi for a in seen))
    anchors = [
        0x555D66F, 0x555DCE0, 0x58F9C6E, 0x58F9C74, 0x58F9C87, 0x58F9C8E, 0x58F9C95,
        0x58F9EF1, 0x58F9EF8, 0x58F9EFB, 0x58F9F0E, 0x58F9F31,
        0x58F1D83, 0x58F1D8A, 0x58F1D90, 0x58F1DB7,
        0x5911EA4, 0x5911F83, 0x5911FE0, 0x59120C8, 0x59120D6,
        0x59121AA, 0x59121B3, 0x59121DD, 0x5903118, 0x5903462, 0x59034E9, 0x5903562, 0x59035AD,
        0x59035BA, 0x5903A47, 0x5903A91, 0x5903B12, 0x5903B50, 0x5903B8C,
        0x5903D7B, 0x5903D81, 0x5903D91, 0x5904282, 0x59042ED, 0x59042F6,
        0x590463B, 0x5904899, 0x59048A1, 0x5904AB0, 0x5904B63, 0x5904B78,
    ]
    # Static spot counterpart of the two dispatch loops. No spot fixtures here.
    spot = [0x5907CDF, 0x5907D24, 0x5907D93, 0x5907DCD, 0x5907E04]
    sites = {}
    for pc in anchors + spot:
        require((pc in seen) == (pc not in spot), f'anchor {pc:#x}')
        off = image.offset(pc)
        row = next(md.disasm(image.blob[off:off+15], pc, count=1))
        site = dict(fde=hex(image.fde(pc)[0]), offset=hex(off), raw=row.bytes.hex(),
                    visited=pc in seen, instruction=row.mnemonic+' '+row.op_str)
        if row.mnemonic == 'call' and 'rip' in row.op_str:
            slot = pc + row.size + int.from_bytes(row.bytes[-4:], 'little', signed=True)
            site['slot'] = hex(slot)
            site['destination'] = hex(image.relative()[slot])
        sites[hex(pc)] = site
    return dict(target=TARGET, instructions=instructions, actions=actions, stubs=stubs,
                unique_pcs=len(seen), fde_entries_seen=[hex(a) for a in sorted(hits & seen)],
                fdes=bodies, sites=sites)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--save', action='store_true')
    args = ap.parse_args()
    image = x.load_image()
    require(sha256(image.blob).hexdigest() == TARGET, 'wrong ELF')
    all_full, all_direct, seen, stubs, traces = [], [], set(), Counter(), {}
    instructions, actions, hits = 0, Counter(), set(ENTRY)
    for name, ops in cases():
        w, direct, full, raw = run(image, name, ops)
        all_full.extend(full)
        all_direct.extend(direct)
        traces[name] = raw
        instructions += w.steps
        actions.update(op.split()[0] for op in ops)
        stubs.update(w.stubbed)
        seen.update(w.seen)
        hits.update(w.real.hit)
        print(name, len(ops), w.steps, flush=True)
    print('ops', actions, 'stubs', stubs, 'instructions', instructions)
    rec = records(image, seen, instructions, actions, stubs, hits)
    for filename, body in [('book.tsv', '\n'.join(all_direct) + '\n'),
                           ('exchange.tsv', '\n'.join(all_full) + '\n'),
                           ('records.json', json.dumps(rec, sort_keys=True, indent=1) + '\n'),
                           ('observations.json', json.dumps(traces, sort_keys=True, indent=1) + '\n')]:
        if args.save:
            (HERE / filename).write_text(body, encoding="utf-8")
        else:
            require((HERE / filename).read_text(encoding="utf-8") == body, filename + ' drift')
        print(filename, sha256(body.encode()).hexdigest())


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Python assertions must be enabled')
    main()
