#!/usr/bin/env python3
"""Which type do the 60 functions of node #115 that write the fields `name`, `hsc`, `i` serialize?

Writes writers.tsv. With --check it compares it instead. The captured binary is read as data only.
"""
import collections, re, sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET.parent / 'RE-001-node115-function-owners'))
import decode  # noqa: E402
from features import Features  # noqa: E402

SOURCE = 'l1/src/raw_signature_tracker.rs'
# One row per tracker instance: what holds it, the field offset, the parents that write it (MessagePack, then JSON, one per code
# copy), and the instructions that hand the same field to a function with a Location in raw_signature_tracker.rs.
# An instruction is (function, address, text); the last one calls the source-file function, directly or through the named wrapper.
BRIDGE = ((0x291e600, 0x44d2370, 0x5afb950), (0x291ea40, 0x44d27a0, 0x5afb5a0))
INSTANCES = [
    ('Bridge2', 0x18, BRIDGE, 0x368d380, [(0x44d6400, 0x44d65f0, 'add rsi, 0x18'), (0x44d6400, 0x44d660b, 'call 0x3f0e670'), (0x3f0e670, 0x3f0e6a2, 'call 0x368d380')]),
    ('Bridge2', 0x80, BRIDGE, 0x368acd0, [(0x44d7210, 0x44d7283, 'mov r14, rsi'), (0x44d7210, 0x44d76b9, 'sub r14, -0x80'), (0x44d7210, 0x44d775e, 'mov rsi, r14'),
                                          (0x44d7210, 0x44d7765, 'call 0x368acd0')]),
    ('Bridge2', 0xb8, BRIDGE, 0x368c5b0, [(0x44d7b10, 0x44d7b59, 'mov r14, rsi'), (0x44d7b10, 0x44d7daa, 'lea r13, [r14 + 0xb8]'), (0x44d7b10, 0x44d7def, 'mov rsi, r13'),
                                          (0x44d7b10, 0x44d7df5, 'call 0x3f0eb10'), (0x3f0eb10, 0x3f0eb42, 'call 0x368c5b0')]),
    ('Bridge2', 0xf0, BRIDGE, 0x368e2e0, [(0x44d69f0, 0x44d6a0c, 'mov r15, rsi'), (0x44d69f0, 0x44d6f25, 'add r15, 0xf0'), (0x44d69f0, 0x44d6fb8, 'mov rsi, r15'),
                                          (0x44d69f0, 0x44d6fbe, 'call 0x368e2e0')]),
    ('Bridge2', 0x128, BRIDGE, 0x368b9d0, [(0x44d7f10, 0x44d7f27, 'mov r14, rsi'), (0x44d7f10, 0x44d7f6f, 'mov qword ptr [rsp + 8], r14'),
                                           (0x44d7f10, 0x44d8085, 'mov rax, qword ptr [rsp + 8]'), (0x44d7f10, 0x44d808a, 'lea rdi, [rax + 0x128]'),
                                           (0x44d7f10, 0x44d80c1, 'call 0x3f0e920'), (0x3f0e920, 0x3f0e93a, 'mov rsi, rdi'), (0x3f0e920, 0x3f0e952, 'call 0x368b9d0')]),
    ('CStaking', 0x98, ((0x2cea160, 0x3d30d90, 0x56751e0), (0x2c79fa0, 0x3c38550, 0x5611d80)), 0x368fa30,
     [(0x3c3c260, 0x3c3c279, 'mov r14, rsi'), (0x3c3c260, 0x3c3c70e, 'lea r13, [r14 + 0x98]'), (0x3c3c260, 0x3c3c75e, 'mov rsi, r13'), (0x3c3c260, 0x3c3c767, 'call 0x368fa30')]),
    ('Exchange', 0x3d40, ((0x2c6bee0, None, 0x5480950), (0x2c6c800, None, 0x55fcdf0)), 0x5378220,
     [(0x54cd440, 0x54cd586, 'lea rbx, [rax + 0x3d40]'), (0x54cd440, 0x54cd5db, 'mov qword ptr [rsp + 0x138], rbx'), (0x54cd440, 0x54cd60f, 'mov r12, qword ptr [rsp + 0x138]'),
      (0x54cd440, 0x54cd642, 'mov rsi, r12'), (0x54cd440, 0x54cd64e, 'call 0x57c8f60'), (0x57c8f60, 0x57c8f77, 'call 0x5378220')]),
]
# The two HashSignatureTracker fields hold their RawSignatureTracker at offset 0.
HASH = [(0x5afadd0, 0x5afadec, 'mov r14, rsi'), (0x5afadd0, 0x5afae80, 'mov qword ptr [rsp + 0x30], r14'), (0x5afadd0, 0x5afb159, 'mov r14, qword ptr [rsp + 0x30]'),
        (0x5afadd0, 0x5afb15e, 'mov rsi, r14'), (0x5afadd0, 0x5afb16f, 'call 0x537aa60'),
        (0x5afa7f0, 0x5afa80c, 'mov r14, rsi'), (0x5afa7f0, 0x5afa8a0, 'mov qword ptr [rsp + 0x30], r14'), (0x5afa7f0, 0x5afab79, 'mov r14, qword ptr [rsp + 0x30]'),
        (0x5afa7f0, 0x5afab7e, 'mov rsi, r14'), (0x5afa7f0, 0x5afab8f, 'call 0x537b870')]
FILES = {0x44d7b10: 'l1/src/bridge2.rs', 0x44d7f10: 'l1/src/bridge2.rs', 0x3c3c260: 'l1/src/c_staking/jailing.rs', 0x54cd440: 'l1/src/exchange/impl_global.rs',
         0x5afadd0: 'l1/src/abci/hash_signature_tracker.rs', 0x5afa7f0: 'l1/src/abci/hash_signature_tracker.rs'}
JSON = (552, 678)
# Other code copies reach the same Exchange fields from another base: +0x3d40, +0x3d98 and +0x3e50 all move by one constant.
SHIFT = {0x3c13960: -0x1b20, 0x3c2f460: -0x1b20, 0x5481900: 0xb70, 0x55fc350: 0xb70}
EXPECTED = sorted([('Bridge2', o) for o in (0x18, 0x80, 0xb8, 0xf0, 0x128)] + [('CStaking', 0x98), ('Exchange', 0x3d40), ('HashSignatureTracker', 0x3d98),
                  ('HashSignatureTracker', 0x3e50), ('ActionTracker', 0)])


def copy_of(a):
    """The binary holds three copies of the serializers, in separate address ranges."""
    return 0 if a < 0x3600000 else 1 if a < 0x5000000 else 2


class Links:
    def __init__(self):
        self.x = Features(decode.Image(), decode.load())
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.memo = {}

    def code(self, a):
        if a not in self.memo:
            self.memo[a] = list(self.md.disasm(self.x.image.read('.text', a, self.x.size[a]), a))
        return self.memo[a]

    def instruction(self, f, at, text):
        got = [f'{i.mnemonic} {i.op_str}' for i in self.code(f) if i.address == at]
        if got != [text]:
            raise ValueError(f'{at:#x}: {got}, expected {text}')

    def argument(self, caller, offset):
        """The `lea` of a struct field that the call or jump at `offset` passes on, within the fourteen instructions before it."""
        ins = self.code(caller)
        k = next(i for i, v in enumerate(ins) if v.address - caller == offset)
        for v in reversed(ins[max(0, k - 14):k]):
            m = re.fullmatch(r'r\w+, \[(r\w+) \+ (0x\w+|\d+)\]', v.op_str)
            if v.mnemonic == 'lea' and m and m[1] not in ('rip', 'rsp'):
                return int(m[2], 0)
            if v.mnemonic == 'call':
                return None

    def parents(self, writer):
        """Nearest callers that pass a struct field, through field-writer helpers that pass their argument on unchanged."""
        front, through = [writer], []
        for _ in range(4):
            found, up = [], []
            for t in front:
                for c in sorted(self.x.callers.get(t, ())):
                    for o, _, to in self.x.by[c][4]:
                        if to == t:
                            off = self.argument(c, o)
                            if off is None:
                                up.append(c)
                            else:
                                found.append((c, off))
            if found:
                return sorted(set(found)), through
            through, front = through + up, sorted(set(up))
        return [], through


def build():
    k = Links()
    x = k.x
    writers = [a for a in x.by if {'name', 'hsc', 'i'} <= x.texts[a]]
    cited = sorted(a for a in x.by if any(p[0] == SOURCE for p in x.locations[a]))
    # Decoders of the struct itself: they name the type and are not its small map helpers.
    readers = [a for a in x.by if x.types[a] == {'RawSignatureTracker'} and x.size[a] > 3000]
    count = collections.Counter((copy_of(a), 'JSON' if x.size[a] in JSON else 'MessagePack') for a in writers)
    json_reader = lambda a: any('serde_json' in p[0] for p in x.locations[a]) or not any('rmp-serde' in p[0] for p in x.locations[a])
    read = collections.Counter('JSON' if json_reader(a) else 'MessagePack' for a in readers)
    for f, path in FILES.items():
        if path not in {p[0] for p in x.locations[f]}:
            raise ValueError(f'{f:#x} does not cite {path}')
    for *_, method, chain in INSTANCES:
        if method not in cited:
            raise ValueError(f'{method:#x} does not cite {SOURCE}')
        for step in chain:
            k.instruction(*step)
    for step in HASH:
        k.instruction(*step)
    place = {(p, off): (name, off) for name, off, groups, _, _ in INSTANCES for g in groups for p in g if p}
    rows = []
    for a in writers:
        found, through = k.parents(a)
        shifted = sorted({off - SHIFT.get(p, 0) for p, off in found})
        hit = {place[f] for f in found if f in place} | {('Exchange', 0x3d40) for _ in found if shifted == [0x3d40]}
        form = 'JSON' if x.size[a] in JSON else 'MessagePack'
        if hit:
            (name, off), = hit
            basis = 'offset'
        elif shifted in ([0x3d98], [0x3e50]):
            name, off, basis = 'HashSignatureTracker', shifted[0], 'elimination'
        else:
            name, off, basis = 'ActionTracker', '', 'elimination'
        rows.append((a, x.size[a], form, copy_of(a), name, off, basis))
    for c in range(3):  # each copy writes every instance once per format
        for form in ('JSON', 'MessagePack'):
            got = sorted((r[4], r[5] or 0) for r in rows if r[3] == c and r[2] == form)
            if got != EXPECTED:
                raise ValueError(f'copy {c} {form}: {got}')
    twins = {}
    for r in rows:
        if r[6] == 'offset':
            twins.setdefault(x.by[r[0]][3], r[0])
    rows = [r[:6] + (r[6] if r[6] == 'offset' or x.by[r[0]][3] not in twins else f'elimination, same masked code as {twins[x.by[r[0]][3]]:#x}',) for r in rows]
    # Which types hold a RawSignatureTracker, read from the decoders: the type named by the nearest caller that names one.
    holders = collections.Counter()
    for a in readers:
        seen, front, named = {a}, [a], set()
        while front and not named:
            front = [c for f in front for c in x.callers.get(f, ()) if c not in seen]
            seen.update(front)
            named = {t for c in front for t in x.types[c]}
        holders['JSON' if json_reader(a) else 'MessagePack', '/'.join(sorted(named))] += 1
    summary = [('writers', len(writers)), ('writers linked by field offset', sum(r[6] == 'offset' for r in rows)),
               ('writers by elimination, same masked code as a linked one', sum('same masked' in r[6] for r in rows)),
               ('writers by elimination only', sum(r[6] == 'elimination' for r in rows)),
               (f'functions with a Location in {SOURCE}', len(cited)), ('of these, methods linked to an instance by instructions', len(INSTANCES) + 2)]
    summary += [(f'{f} readers of RawSignatureTracker inside {t}', n) for (f, t), n in sorted(holders.items())]
    # One level further up for the ActionTracker field, which the writers reach only by elimination.
    for inner in ('ActionTracker', 'ValidatorL1VoteTracker'):
        up = collections.Counter()
        for a in (a for a in x.by if x.types[a] == {inner} and x.size[a] > 64):
            seen, front, named = {a}, [a], set()
            while front and not named:
                front = [c for f in front for c in x.callers.get(f, ()) if c not in seen]
                seen.update(front)
                named = {t for c in front for t in x.types[c]}
            up['/'.join(sorted(named)) or 'no named caller'] += 1
        summary += [(f'decoders of {inner} called from a decoder of {t}', n) for t, n in sorted(up.items())]
    tsv = 'start_va\tsize\tformat\tcopy\theld_by\tfield_offset\tbasis\n' + ''.join(
        '\t'.join((f'{r[0]:#x}', str(r[1]), r[2], str(r[3]), r[4], f'{r[5]:#x}' if r[5] != '' else '', r[6])) + '\n' for r in rows)
    return tsv, summary


if __name__ == '__main__':
    tsv, summary = build()
    if '--check' in sys.argv:
        if (PACKET / 'writers.tsv').read_text() != tsv:
            raise SystemExit('writers.tsv: the rebuilt table differs')
    else:
        (PACKET / 'writers.tsv').write_text(tsv)
    for name, n in summary:
        print(f'{n:4} {name}')
