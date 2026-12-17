#!/usr/bin/env python3
"""RE-010 #3920: run the node #115 deploy dispatcher's HIP-3 authorization stage.

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. Each vector enters the dispatcher 0x2c47660
at its real entry with a controlled action image, caller address and DEX row,
and stops at the first join it reaches:

  0x2c485b2  authorized (owner match or sub-deployer membership)
  0x2c483eb  error join, status in R13W (0x178, 0xf3, 0xf4)
  0x2c48655  error join, status in R13W (0x156, 0x178)
  0x2c48472  error join, status in R13W; status 0xf0 carries a message (RDX, R12)
  0x2c47ebd  payload-stage failure (must not occur)

Real code: the dispatcher, the sub-deployer membership lookup 0x469e170, its
VecDeque binary search 0x4552d70 and the status drop 0x44e0810. Modelled: the
payload stages (each returns its success layout; the five group stages write
flag byte +0x28 = 1 on their only success path, checked statically here), the
row lookup by name through GOT slot 0x64e6a68 (returns the configured row after
checking the name field it receives), the raw 2 list converters, alloc and memcmp.

The records must equal oracle.tsv, which
src/dex-registry/tests/authorization_emulated.rs replays against
DexRegistry::authorize_hip3_action. Negative controls patch single code bytes
or the stage flag and require records to change; a decoy sorts the sub-deployer
VecDeque by the raw action byte instead of the #115 order.

    python3 research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation/verify.py [--write]
"""
import argparse
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402

ORACLE = HERE / 'oracle.tsv'
NONE = 0x8000000000000000          # Main sentinel at row +0x378; existing-row word of raw 0/1

DISPATCH = 0x2c47660
NAME_SLOT = 0x64e6a68              # DEX row by name: modelled
ALLOC_SLOT = 0x64df480             # malloc(size): only EDI is set at both call sites
MEMCMP_SLOT = 0x64dfb50
ASSET_STAGE = 0x2c66560
CONVERTERS = (0x2d55b30, 0x22b2a70)
GROUP_STAGES = (0x2c66730, 0x2c66a20, 0x2c66d00, 0x2c66fe0, 0x2c672c0)
RAW_TABLE, STATE_TABLE, SELECTOR_TABLE = 0x60a7a8, 0x60a7f0, 0x60a800
SINKS = (0x2c485b2, 0x2c483eb, 0x2c48655, 0x2c48472, 0x2c47ebd)
SELECTOR_JOIN, OWNER_CHECK, MEMBERSHIP = 0x2c4834f, 0x2c4839a, 0x469e170

BODIES = {
    0x2c47660: (0x2c4d2e9, 'deploy dispatcher'),
    0x469e170: (0x469e2d2, 'sub-deployer membership lookup'),
    0x4552d70: (0x4553089, 'VecDeque binary search'),
    0x44e0810: (0x44e0b5a, 'status drop'),
    0x2c66730: (0x2c66a1d, 'group stage, raw 8/9/10 (modelled)'),
    0x2c66a20: (0x2c66cfd, 'group stage, raw 6 (modelled)'),
    0x2c66d00: (0x2c66fdd, 'group stage, raw 13 (modelled)'),
    0x2c66fe0: (0x2c672bd, 'group stage, raw 7 (modelled)'),
    0x2c672c0: (0x2c6759d, 'group stage, raw 12 (modelled)'),
    0x2c66560: (0x2c6672e, 'asset stage, raw 3/15 (modelled)'),
}

# Payload use per raw tag, read from the arms: a String (cap, ptr, len) offset
# handed to the name lookup, a group stage given action+8, or an asset field.
ARMS = {
    0: ('name', 0x78), 1: ('name', 0x78), 2: ('name', 0x48), 3: ('asset', 0x08),
    4: ('name', 0x08), 5: ('name', 0x18), 6: ('group', 0x2c66a20), 7: ('group', 0x2c66fe0),
    8: ('group', 0x2c66730), 9: ('group', 0x2c66730), 10: ('group', 0x2c66730),
    11: ('name', 0x08), 12: ('group', 0x2c672c0), 13: ('group', 0x2c66d00),
    14: ('name', 0x08), 15: ('asset', 0x20), 16: ('name', 0x08), 17: ('name', 0x78),
}


def seq(start):
    """A 20-byte address start, start + 1, ...: no two offsets of one address compare equal."""
    return bytes(range(start, start + 20))


DEPLOYER, GRANTED, OTHER, STRANGER = seq(0x10), seq(0x20), seq(0x30), seq(0x90)
CALLERS = (('deployer', DEPLOYER), ('granted', GRANTED), ('other', OTHER), ('stranger', STRANGER))
FILLERS = (seq(0x01), seq(0x40), seq(0xe0))
ROWS = (('main', 0), ('main', 1), ('hip3', 0), ('hip3', 1), ('hip3', 2), ('hip3', 3))
FORMS = ('flat', 'wrap')
NAME = b'dex-name'

# Single-byte code patches: (VA, new byte, what changes).
CONTROLS = [
    (0x2c48358, 0xeb, 'AL gate je -> jmp: skip the disabled check'),
    (0x2c48366, 0x75, 'disabled byte test je -> jne'),
    (0x2c48371, 0x79, 'disabled status 0x178 -> 0x179'),
    (0x2c48388, 0x94, 'Main status setne -> sete (0xf3/0xf4 swap)'),
    (0x2c483db, 0x84, 'owner-only test jne -> je'),
    (0x2c4858b, 0xd0, 'membership key movzx edx, cl -> al'),
    (0x2c483a5, 0x71, 'owner compare schema+0x70 -> +0x71'),
    (0x2c47ce6, 0x84, 'migration Main test jne -> je'),
    (0x2c480f5, 0x69, 'migration state byte +0x468 -> +0x469'),
    (0x2c47a68, 0x09, 'RegisterAsset selector 8 -> 9'),
    (0x2c48339, 0x49, 'hip3Star selector cmovs -> cmovns'),
    (0x2c47a2c, 0x00, 'name-arm AL 1 -> 0'),
]


def binary_order(k):
    """Ord of the action byte in 0x4552d70: hip3Star tags 0..7 sort after 8..22."""
    return (15 if k < 8 else k - 8, k)


class Stop(Exception):
    pass


class Harness:
    def __init__(self, image, patches=None, stage_flag=1, order=binary_order):
        self.image = image
        self.stage_flag = stage_flag
        self.order = order
        self.m = x.Machine(image, patches)
        self.m.real = frozenset((DISPATCH, MEMBERSHIP, 0x4552d70, 0x44e0810))
        self.m.calls = {ASSET_STAGE: self.asset_stage, CONVERTERS[0]: self.convert, CONVERTERS[1]: self.collect}
        for stage in GROUP_STAGES:
            self.m.calls[stage] = self.group_stage
        hooks = {NAME_SLOT: self.lookup, ALLOC_SLOT: self.alloc_hook, MEMCMP_SLOT: self.memcmp}
        self.m.slots = {}
        for k, (slot, hook) in enumerate(sorted(hooks.items())):
            self.m.memory.statics[slot] = x.MARK_BASE + 1 + k
            self.m.slots[x.MARK_BASE + 1 + k] = hook
        base_step = self.m.step

        def step(row):
            pc = base_step(row)
            if pc in (SELECTOR_JOIN, OWNER_CHECK) and self.cl is None:
                self.cl = self.m.regs[x.RCX] & 0xff    # selector byte CL at the first check
            if pc == OWNER_CHECK:
                self.trace.append('owner')
            if pc == MEMBERSHIP:
                self.trace.append('lookup=%#04x' % (self.m.regs[x.RDX] & 0xff))
            if pc in SINKS:
                raise Stop(pc)
            return pc
        self.m.step = step

    # heap ------------------------------------------------------------
    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        if self.top > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt('heap exhausted')
        return at

    def put(self, at, value, size=8):
        self.m.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def zeroed(self, size, align=16):
        at = self.alloc(size, align)
        self.m.memory.put_bytes(at, bytes(size))
        return at

    # modelled callees -------------------------------------------------
    def alloc_hook(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def memcmp(self, m):
        n = m.regs[x.RDX]
        a, b = m.memory.bytes_at(m.regs[x.RDI], n), m.memory.bytes_at(m.regs[x.RSI], n)
        m.regs[x.RAX] = ((a > b) - (a < b)) & x.MASK[8]

    def lookup(self, m):
        if (m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]) != (self.ctx + 0x7c0, self.name, len(NAME)):
            raise x.Halt('name lookup got another field')
        self.put(m.regs[x.RDI], 0x1a2, 2)
        self.put(m.regs[x.RDI] + 8, self.row)

    def group_stage(self, m):
        if (m.regs[x.RSI], m.regs[x.RDX]) != (self.ctx, self.action + 8):
            raise x.Halt('group stage got another payload')
        out = m.regs[x.RDI]
        self.put(out, 0x1a2, 2)
        for off, value in ((8, 0), (0x10, 8), (0x18, 0), (0x20, self.row)):
            self.put(out + off, value)
        self.put(out + 0x28, self.stage_flag, 1)
        m.regs[x.RAX] = out

    def asset_stage(self, m):
        if (m.regs[x.RSI], m.regs[x.RDX]) != (self.ctx, self.action + ARMS[self.raw][1]):
            raise x.Halt('asset stage got another field')
        self.put(m.regs[x.RDI], 0x1a2, 2)
        self.put(m.regs[x.RDI] + 8, self.row)
        m.regs[x.RAX] = m.regs[x.RDI]

    def convert(self, m):
        m.memory.put_bytes(m.regs[x.RDI], bytes(0x48))

    def collect(self, m):
        for off, value in ((0, 0), (8, 8), (0x10, 0)):
            self.put(m.regs[x.RDI] + off, value)

    # images -----------------------------------------------------------
    def address_set(self, members, tall):
        """BTreeSet<[u8; 20]> node: keys at +8 (stride 20), len u16 at +0xe6, edges at +0xe8."""
        keys = sorted(members)

        def node(items, edges=()):
            at = self.zeroed(0x148 if edges else 0xe8, 8)
            for i, key in enumerate(items):
                self.m.memory.put_bytes(at + 8 + 20 * i, key)
            self.put(at + 0xe6, len(items), 2)
            for i, edge in enumerate(edges):
                self.put(at + 0xe8 + 8 * i, edge)
                self.put(edge, at)
                self.put(edge + 0xe4, i, 2)
            return at
        if not tall:
            return node(keys), 0, len(keys)
        mid = len(keys) // 2
        return node(keys[mid:mid + 1], (node(keys[:mid]), node(keys[mid + 1:]))), 1, len(keys)

    def sub_deployers(self, at, selector, form):
        """VecDeque<(action byte, set)> [cap, ptr, head, len], 32-byte slots, sorted by self.order."""
        actions = sorted(range(23), key=self.order)
        cap, head = (23, 0) if form == 'flat' else (32, 20)
        ptr = self.zeroed(32 * cap, 8)
        for i, action in enumerate(actions):
            members = set(FILLERS) | {GRANTED if action == selector else OTHER}
            slot = ptr + 32 * ((head + i) % cap)
            self.put(slot, action)
            for j, value in enumerate(self.address_set(members, form == 'wrap')):
                self.put(slot + 8 + 8 * j, value)
        for j, value in enumerate((cap, ptr, head, len(actions))):
            self.put(at + 8 * j, value)

    def build(self, raw, sub, kind, state, caller, form, selector):
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.raw, self.cl, self.trace = raw, None, []
        self.ctx = self.zeroed(0x800)
        self.row = self.zeroed(0x4a8, 8)
        self.put(self.row + 0x378, NONE if kind == 'main' else (0 if form == 'flat' else NONE - 1))
        self.put(self.row + 0x468, state, 1)
        schema = self.zeroed(0x90, 8)
        self.put(self.row + 0x4a0, schema)
        self.m.memory.put_bytes(schema + 0x70, DEPLOYER)
        self.sub_deployers(schema + 0x50, selector, form)
        self.action = self.zeroed(0xa0, 8)
        self.put(self.action, raw, 1)
        use, off = ARMS[raw]
        if use == 'name':
            self.name = self.zeroed(len(NAME))
            self.m.memory.put_bytes(self.name, NAME)
            for j, value in enumerate((len(NAME), self.name, len(NAME))):
                self.put(self.action + off + 8 * j, value)
        if raw in (0, 1):
            self.put(self.action + 8, NONE)          # existing-row registration word
        if raw == 17:
            self.put(self.action + 8, 0x1234 if sub == 5 else NONE + sub)
        self.caller = self.zeroed(0x18)
        self.m.memory.put_bytes(self.caller, caller)
        self.out = self.zeroed(0x100)

    def run(self, *vector):
        self.build(*vector)
        try:
            self.m.run(DISPATCH, {x.RDI: self.out, x.RSI: self.ctx, x.RDX: self.caller, x.RCX: self.action})
        except Stop as stop:
            pc = stop.args[0]
        else:
            raise x.Halt('dispatcher returned before a join')
        status = self.m.regs[x.R13] & 0xffff
        if pc == 0x2c485b2:
            result = 'ok'
        elif pc == 0x2c47ebd:
            raise x.Halt('payload stage failure')
        elif pc == 0x2c48472 and status == 0xf0:
            text = self.m.memory.bytes_at(self.m.regs[x.RDX], self.m.regs[x.R12])
            result = 'err:0xf0:' + text.decode()
        else:
            result = 'err:%#x' % status
        return result, ','.join(self.trace) or '-'


def cases():
    for raw in range(18):
        for sub in (range(8) if raw == 17 else (None,)):
            yield raw, sub


def derive(h):
    rows, selectors = [], {}
    for raw, sub in cases():
        # Probe: the deployer on an enabled (raw 16: user-disabled) HIP-3 row exposes CL.
        h.run(raw, sub, 'hip3', 1 if raw == 16 else 0, DEPLOYER, 'flat', None)
        selectors[raw, sub] = cl = h.cl
        for kind, state in ROWS:
            for cname, caller in CALLERS:
                for form in FORMS:
                    result, trace = h.run(raw, sub, kind, state, caller, form, cl)
                    if h.cl not in (None, cl):
                        raise x.Halt('selector %#x differs from the probe %#x' % (h.cl, cl))
                    rows.append((raw, sub, cl, kind, state, cname, form, result, trace))
    return rows, selectors


def tables(image):
    def table(base, count):
        out = []
        for i in range(count):
            at = image.offset(base + 4 * i)
            delta = int.from_bytes(image.blob[at:at + 4], 'little', signed=True)
            out.append((base + delta) & x.MASK[8])
        return out
    return {'raw': table(RAW_TABLE, 18), 'state': table(STATE_TABLE, 4), 'selector': table(SELECTOR_TABLE, 18)}


def render(rows, tabs):
    lines = ['# kind\tindex\ttarget  |  auth\traw\tsub\tcl\trow\tstate\tcaller\tform\tresult\ttrace']
    for name, targets in tabs.items():
        lines += ['table-%s\t%d\t%#x' % (name, i, t) for i, t in enumerate(targets)]
    for raw, sub, cl, kind, state, cname, form, result, trace in rows:
        lines.append('auth\t%d\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s' % (
            raw, '-' if sub is None else sub, '-' if cl is None else '%#04x' % cl,
            kind, state, cname, form, result, trace))
    return '\n'.join(lines) + '\n'


def check_bodies(image, failures):
    for start, (end, role) in sorted(BODIES.items()):
        s, e = image.exact_fde(start)
        if e != end:
            failures.append('%s %#x FDE end %#x != %#x' % (role, start, e, end))
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        print('%-40s %#x..%#x %5d B sha256 %s' % (role, s, e, e - s, hashlib.sha256(body).hexdigest()))
    # Each group stage stores status 0x1a2 once, right after flag byte +0x28 = 1.
    for stage in GROUP_STAGES:
        s, e = image.exact_fde(stage)
        body = bytes(image.blob[image.offset(s):image.offset(s) + (e - s)])
        ok, flag = body.find(b'\x66\xc7\x03\xa2\x01'), body.find(b'\xc6\x43\x28\x01')
        if (body.count(b'\x66\xc7\x03\xa2\x01'), body.count(b'\xc6\x43\x28'), ok - flag) != (1, 1, 4):
            failures.append('stage %#x: success flag layout differs' % stage)
        else:
            print('stage %#x: only success store 0x1a2 at %#x follows flag +0x28 = 1 at %#x' % (stage, s + ok, s + flag))


def compare(base, other):
    return sum(a[7:] != b[7:] for a, b in zip(base, other))


def controls(image, rows, failures):
    flat = [r for r in rows if r[6] == 'flat']

    def rerun(**kw):
        h = Harness(image, **kw)
        out = []
        for raw, sub, cl, kind, state, cname, form, _result, _trace in flat:
            try:
                out.append((raw, sub, cl, kind, state, cname, form) + h.run(raw, sub, kind, state, dict(CALLERS)[cname], form, cl))
            except (x.Halt, x.EvidenceError) as err:
                out.append((raw, sub, cl, kind, state, cname, form, 'halt', str(err)))
        return out
    for va, byte, what in CONTROLS:
        original = image.blob[image.offset(va)]
        changed = compare(flat, rerun(patches={va: byte}))
        print('control %#x %02x->%02x %-45s %3d/%d records change' % (va, original, byte, what, changed, len(flat)))
        if not changed:
            failures.append('control %#x not detected' % va)
    changed = compare(flat, rerun(stage_flag=0))
    print('control stage flag +0x28 = 0 (raw 6/7/8/9/10/12/13)%s %3d/%d records change' % (' ' * 13, changed, len(flat)))
    if not changed:
        failures.append('stage flag control not detected')
    changed = compare(flat, rerun(order=lambda k: (k,)))
    print('decoy: VecDeque sorted by the raw action byte (Rust derive order) %3d/%d records change' % (changed, len(flat)))
    if not changed:
        failures.append('sort-order decoy not detected')


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(x.BINARY))
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv')
    args = ap.parse_args()
    try:
        image = x.load_image(args.target)
    except x.EvidenceError as err:
        sys.exit('refusing input: %s' % err)
    failures = []
    check_bodies(image, failures)
    h = Harness(image)
    rows, selectors = derive(h)
    tabs = tables(image)
    text = render(rows, tabs)
    print('raw -> arm: ' + ' '.join('%d:%#x' % kv for kv in enumerate(tabs['raw'])))
    print('state -> target: ' + ' '.join('%d:%#x' % kv for kv in enumerate(tabs['state'])))
    print('selector (CL) per raw tag: ' + ' '.join(
        '%d%s:%#04x' % (raw, '' if sub is None else '.%d' % sub, cl) for (raw, sub), cl in selectors.items()))
    results = {}
    for r in rows:
        results[r[7]] = results.get(r[7], 0) + 1
    print('records %d, steps %d: %s' % (len(rows), h.m.steps, ', '.join('%s %d' % kv for kv in sorted(results.items()))))
    covered = {}
    for va in h.m.seen:
        start, _ = image.fde(va)
        covered[start] = covered.get(start, 0) + 1
    print('instructions executed per body: ' + ', '.join('%#x:%d' % kv for kv in sorted(covered.items())))
    # The record set must not depend on the container form or the Hip3 word at +0x378.
    by_form = {}
    for r in rows:
        by_form.setdefault(r[:6], set()).add(r[7:])
    if any(len(v) != 1 for v in by_form.values()):
        failures.append('flat and wrap containers disagree')
    controls(image, rows, failures)
    if args.write:
        ORACLE.write_text(text)
    elif not ORACLE.exists() or ORACLE.read_text() != text:
        failures.append('oracle.tsv differs from the re-derived records')
    print('oracle.tsv sha256 %s' % hashlib.sha256(text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
