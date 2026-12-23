#!/usr/bin/env python3
"""RE-007 #3920: what does node #115 check before a registerAsset / registerAsset2 action (Hip3DeployAction raw 0 / 1) reaches the deploy adapter 0x29467e0?

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed.

RE-010-node115-deploy-route-checks ran the central caller 0x2c1c680, the
MultiSig caller 0x2c12690 and the router 0x2bdbaa0 on raw 11. This packet
reuses that harness unchanged (same state, DEX table, maps, account, hooks and
modes) and changes only the Hip3DeployAction value: byte 0 = raw 0, 1 or 17,
the DEX name String at value +0x78 (cap, ptr, len), and the schema Option at
value +8 (word +8 = i64::MIN for None; otherwise a full-name String at +8 and
a byte at +0x3d). The selection 0x2947ff0 sends raw 0 and raw 1 to arm
0x2948061 (table 0x5fe5ac entries 0 and 1) and raw 17 to arm 0x29481e7.

    python3 -B research/work-items/RE-007-i3920-register-asset-route-checks/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    'deploy_route_checks', ROOT / 'research' / 'work-items' / 'RE-010-node115-deploy-route-checks' / 'verify.py')
rc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rc)
ad, act, x = rc.ad, rc.act, rc.x

ROUTES_TSV = HERE / 'routes.tsv'
DROP = 0x2931e00                       # action-error drop (from 0x294861a)
EXTRA_BODIES = {DROP: (0x293214a, 'action-error drop of the lookup result (Some schema path)')}

TABLE_ENTRIES = [
    (0x5fe5ac, 0, 0x2948061, 'selection arm of raw 0 (registerAsset)'),
    (0x5fe5ac, 1, 0x2948061, 'selection arm of raw 1 (registerAsset2): the same arm'),
    (0x5fe5ac, 17, 0x29481e7, 'selection arm of raw 17: name at value +0x78, joins the raw 11 lookup'),
    (0x5fe5ac, 11, 0x294801b, 'selection arm of raw 11 (route-checks packet)'),
]
ANCHORS = [
    (0x2948061, 'mov rcx, qword ptr [rsi + 0x88]', None, 'raw 0/1: DEX name length at value +0x88'),
    (0x2948068, 'cmp rcx, 0x65', None, 'raw 0/1: length bound'),
    (0x294806c, 'jb 0x2948292', None, 'raw 0/1: length <= 100 continues'),
    (0x2948076, 'mov word ptr [rbx], 0x158', None, 'raw 0/1: longer -> 0x158'),
    (0x2948298, 'mov rdx, qword ptr [rsi + 0x80]', None, 'raw 0/1: name pointer at value +0x80'),
    (0x29482a5, 'call qword ptr [rip + 0x3b9e7bd]', 0x64e6a68, 'raw 0/1: row by name (0x446af70)'),
    (0x29482b4, 'jne 0x29484d4', None, 'raw 0/1: lookup error -> schema test'),
    (0x294853d, 'xor esi, esi', None, 'raw 0/1: schema test starts from 0'),
    (0x294853f, 'cmp rsi, qword ptr [r14 + 8]', None, '0 - word +8 overflows only for i64::MIN (None)'),
    (0x2948543, 'jno 0x29485a6', None, 'raw 0/1: Some schema -> continue without a row'),
    (0x29485a6, 'movzx r14d, byte ptr [r14 + 0x3d]', None, 'raw 0/1: flag = value byte +0x3d'),
    (0x294861a, 'call 0x2931e00', None, 'raw 0/1: drop the lookup error'),
    (0x294861f, 'jmp 0x2948382', None, 'raw 0/1: build the one-element selection'),
    (0x2948545, 'movzx esi, byte ptr [rsp + 0x74]', None, 'raw 0/1, None schema: copy the lookup error out'),
    (0x29481e7, 'mov ecx, 0x78', None, 'raw 17: name String at value +0x78'),
    (0x29481f5, 'cmp rcx, 0x64', None, 'raw 17: length bound'),
    (0x2948217, 'jne 0x294823b', None, 'raw 17 (and 11): lookup error copied out, no schema test'),
    (0x29482ef, 'cmp r14, qword ptr [r15 + r12 + 0x378]', None, 'row found: Main row -> flag 0'),
    (0x294830d, 'cmp qword ptr [r15 + 0x408], rax', None, 'row found: flag = row +0x408 != i64::MIN+1'),
    (0x294839b, 'mov qword ptr [rsp], 6', None, 'one element, tag 6'),
    (0x446af8d, 'mov cx, 0x156', None, 'row by name: not found -> 0x156'),
    (0x446afc0, 'cmp rbp, qword ptr [r12 + 0x378]', None, 'row by name: skips the Main row'),
    (0x446aff3, 'je 0x446b02a', None, 'row by name: empty name on an empty table panics'),
]

ROWS = {'abc': 'HIP-3 row, +0x408 = 0', 'xyz': 'HIP-3 row, +0x408 = i64::MIN+1',
        '""': 'Main row', 'qqq': 'no row'}

# (name, raw, caller, DEX, schema (None or byte +0x3d), account {user: byte +0x3d}, alias, address set)
BASE = [
    ('row-flag1-unset', 'Z', 'abc', None, {'Z': 2}, {}, ()),
    ('row-flag1-same', 'Z', 'abc', None, {'Z': 0}, {}, ()),
    ('row-flag1-other', 'Z', 'abc', None, {'Z': 1}, {}, ()),
    ('row-flag0-unset', 'Z', 'xyz', None, {'Z': 2}, {}, ()),
    ('row-flag0-other', 'Z', 'xyz', None, {'Z': 0}, {}, ()),
    ('main-unset', 'Z', '""', None, {'Z': 2}, {}, ()),
    ('row-no-account', 'Z', 'abc', None, {}, {}, ()),
    ('row-schema0', 'Z', 'abc', 0, {'Z': 2}, {}, ()),
    ('row0-schema1', 'Z', 'xyz', 1, {'Z': 2}, {}, ()),
    ('new-none', 'Z', 'qqq', None, {'Z': 2}, {}, ()),
    ('new-none-no-account', 'Z', 'qqq', None, {}, {}, ()),
    ('new-schema0-unset', 'Z', 'qqq', 0, {'Z': 2}, {}, ()),
    ('new-schema1-unset', 'Z', 'qqq', 1, {'Z': 2}, {}, ()),
    ('new-schema0-same', 'Z', 'qqq', 0, {'Z': 1}, {}, ()),
    ('new-schema1-same', 'Z', 'qqq', 1, {'Z': 0}, {}, ()),
    ('new-schema0-other', 'Z', 'qqq', 0, {'Z': 0}, {}, ()),
    ('new-schema1-other', 'Z', 'qqq', 1, {'Z': 1}, {}, ()),
    ('new-schema-no-account', 'Z', 'qqq', 1, {}, {}, ()),
    ('new-schema-system-user', 'S', 'qqq', 0, {}, {}, ()),
    ('new-schema-alias', 'Z', 'qqq', 1, {'A': 2}, {'Z': 'A'}, ()),
    ('new-schema-set', 'Z', 'qqq', 1, {'Z': 2}, {}, ('Z',)),
    ('name-100-new-schema', 'Z', 'M*100', 1, {'Z': 2}, {}, ()),
    ('name-101-none', 'Z', 'N*101', None, {'Z': 2}, {}, ()),
    ('name-101-schema', 'Z', 'N*101', 1, {'Z': 2}, {}, ()),
]
VECTORS = [(name, raw) + tuple(rest) for raw in (0, 1) for name, *rest in BASE] + [
    # Raw 17 reads its name at the same offset but has no schema fallback.
    ('raw17-row-flag1-unset', 17, 'Z', 'abc', 0, {'Z': 2}, {}, ()),
    ('raw17-new-word8-not-none', 17, 'Z', 'qqq', 1, {'Z': 2}, {}, ()),
]
MODES = rc.MODES

# Controls: (modes, code patches {VA: byte}, data overrides {VA: dword}, what).
CONTROLS = [
    (('central', 'multisig'), {0x29485aa: 0x3e}, {}, 'flag byte +0x3d -> +0x3e (0x29485a6)'),
    (('central', 'multisig'), {0x2948543: 0x70}, {}, 'Some-schema test jno -> jo (0x2948543)'),
    (('central', 'multisig'), {0x294806b: 0x66}, {}, 'raw 0/1 name bound 0x65 -> 0x66 (0x2948068)'),
    (('central', 'nested'), {}, {0x5fe5ac + 4 * 0: (0x29481e7 - 0x5fe5ac) & 0xffffffff},
     'selection entry 0 -> raw 17 arm 0x29481e7'),
    (('central',), {0x2948316: 0x94}, {}, 'row flag setne -> sete (0x2948314)'),
]


class Routes(rc.Routes):
    def __init__(self, image, patches=None, data=None):
        super().__init__(image, patches, data)
        m = self.h.m
        m.real = frozenset(set(m.real) | set(EXTRA_BODIES))

    def build(self, vector):
        name, raw, caller, dex, schema, account, alias, addr_set = vector
        w = super().build((name, caller, dex, account, alias, {}, addr_set))
        h, m = self.h, self.h.m
        value = w['value']
        m.memory.put_bytes(value, bytes(0xa0))
        h.put(value, raw, 1)
        if schema is None:
            h.put(value + 8, act.NONE)
        else:
            h.string(value + 8, b'Full Name')
            h.put(value + 0x3d, schema, 1)
        h.string(value + 0x78, act.expand(dex))
        m.memory.put_bytes(w['inner'] + 8, m.memory.bytes_at(value, 0xa0))
        return w


def describe(vector):
    name, raw, caller, dex, schema, account, alias, addr_set = vector
    parts = ['raw %d' % raw, 'caller %s' % caller, 'DEX %s (%s)' % (dex, ROWS.get(dex, 'no row' if dex[0] == 'M'
                                                                         else 'name over 100 bytes')),
             'schema ' + ('None' if schema is None else 'Some, +0x3d=%d' % schema),
             'account ' + (','.join('%s:+0x3d=%d' % kv for kv in account.items()) or 'none')]
    if alias:
        parts.append('alias ' + ','.join('%s>%s' % kv for kv in alias.items()))
    if addr_set:
        parts.append('set ' + ','.join(addr_set))
    return '; '.join(parts)


def derive(image, patches=None, data=None, modes=MODES, safe=False):
    routes = Routes(image, patches, data)
    rows = []
    for vector in VECTORS:
        for mode in modes:
            try:
                row = routes.run(mode, vector)
            except x.Halt as err:
                if not safe:
                    raise
                row = ['halt: %s' % err, '-', '-', '-', '-']
            rows.append(['%s/raw%d' % (vector[0], vector[1]), describe(vector), mode] + row)
    return rows, routes


def render(rows):
    head = ('# vector\tsetup\tmode\tcalls in order (=result: two-hop some/none, probe found, classifier reducing, '
            'status word; set:*n = n memcmp calls)\tuser given to the two checks'
            '\toutcome (adapter registers, or out +0 tag 0xf and +0x10 status)\taccount byte +0x3d after'
            '\tstate bytes written')
    return '\n'.join([head] + ['\t'.join(r) for r in rows]) + '\n'


def check_static(image, failures):
    for start, (end, role) in EXTRA_BODIES.items():
        got = image.exact_fde(start)
        if got != (start, end):
            failures.append('FDE %#x: %s, expected end %#x' % (start, got, end))
        else:
            body = bytes(image.blob[image.offset(start):image.offset(end)])
            print('FDE %#x..%#x %6d B sha256 %s  %s' % (start, end, end - start, hashlib.sha256(body).hexdigest(), role))
    for start in (rc.SELECT, 0x446af70):
        end = image.exact_fde(start)[1]
        body = bytes(image.blob[image.offset(start):image.offset(end)])
        print('FDE %#x..%#x %6d B sha256 %s' % (start, end, end - start, hashlib.sha256(body).hexdigest()))
    for table, k, target, what in TABLE_ENTRIES:
        got = rc.entry(image, table, k)
        print('table %#x[%d] = %#x  %s' % (table, k, got, what))
        if got != target:
            failures.append('table %#x[%d] = %#x, expected %#x' % (table, k, got, target))
    for va, text, want_rip, what in ANCHORS:
        got, _, rip = ad.decode_at(image, va)
        print('anchor %#x %-44s %s' % (va, got + ('' if rip is None else ' -> %#x' % rip), what))
        if got != text or (want_rip is not None and rip != want_rip):
            failures.append('anchor %#x: %r (%s), expected %r' % (va, got, rip and hex(rip), text))


EXPECT = {
    # vector (without raw) -> central outcome prefix and account byte after
    'row-flag1-unset': ('adapter', '0'), 'row-flag1-same': ('adapter', '0'), 'row-flag1-other': ('0xf:0x1a0', '1'),
    'row-flag0-unset': ('adapter', '1'), 'row-flag0-other': ('0xf:0x1a0', '0'), 'main-unset': ('adapter', '1'),
    'row-no-account': ('0xf:0x36', '-'), 'row-schema0': ('adapter', '0'), 'row0-schema1': ('adapter', '1'),
    'new-none': ('0xf:0x156', '2'), 'new-none-no-account': ('0xf:0x156', '-'),
    'new-schema0-unset': ('adapter', '1'), 'new-schema1-unset': ('adapter', '0'),
    'new-schema0-same': ('adapter', '1'), 'new-schema1-same': ('adapter', '0'),
    'new-schema0-other': ('0xf:0x1a0', '0'), 'new-schema1-other': ('0xf:0x1a0', '1'),
    'new-schema-no-account': ('0xf:0x36', '-'), 'new-schema-system-user': ('adapter', '-'),
    'new-schema-alias': ('adapter', '0'), 'new-schema-set': ('0xf:0x120', '2'),
    'name-100-new-schema': ('adapter', '0'), 'name-101-none': ('0xf:0x158', '2'),
    'name-101-schema': ('0xf:0x158', '2'),
    'raw17-row-flag1-unset': ('adapter', '0'), 'raw17-new-word8-not-none': ('0xf:0x156', '2'),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--write', action='store_true', help='rewrite routes.tsv')
    args = ap.parse_args()
    image = x.load_image()
    failures = []
    check_static(image, failures)
    rows, routes = derive(image)
    text = render(rows)
    m = routes.h.m
    covered = {}
    for va in m.seen:
        start = image.fde(va)[0]
        covered[start] = covered.get(start, 0) + 1
    print('steps %d; instructions executed per body: %s' % (m.steps, ', '.join(
        '%#x:%d' % kv for kv in sorted(covered.items()))))
    if DROP not in covered:
        failures.append('the error drop 0x2931e00 never ran')
    by = {}
    for row in rows:
        print('%-36s %-8s %s | %s | +0x3d %s' % (row[0], row[2], row[5], row[3], row[6]))
        by.setdefault(row[0], {})[row[2]] = row
    for label, v in sorted(by.items()):
        base = label.rsplit('/', 1)[0]
        want_out, want_byte = EXPECT[base]
        got = v['central']
        if not got[5].startswith(want_out) or got[6] != want_byte:
            failures.append('%s: central %s / +0x3d %s, expected %s / %s' % (label, got[5], got[6], want_out,
                                                                            want_byte))
        if got[7] != 'none':
            failures.append('%s: state bytes written %s' % (label, got[7]))
    for mode in ('multisig', 'nested'):
        same = sum(1 for v in by.values() if v['central'][5].split(' rdi=')[0] == v[mode][5].split(' rdi=')[0]
                   and v['central'][4] == v[mode][4] and v['central'][6] == v[mode][6])
        print('central and %s outcomes, check users and +0x3d equal on %d/%d vectors' % (mode, same, len(by)))
        if same != len(by):
            failures.append('central and %s differ' % mode)
    for raw0 in [k for k in by if k.endswith('/raw0')]:
        raw1 = raw0[:-1] + '1'
        for mode in MODES:
            if by[raw0][mode][3:] != by[raw1][mode][3:]:
                failures.append('raw 0 and raw 1 differ: %s %s' % (raw0, mode))
    print('raw 0 and raw 1 records equal (after the label) on %d vectors x %d modes'
          % (sum(1 for k in by if k.endswith('/raw0')), len(MODES)))
    reached = sum(1 for v in by.values() if v['router'][5].startswith('adapter'))
    print('router from its own entry reaches the adapter on %d/%d vectors' % (reached, len(by)))
    if reached != len(by):
        failures.append('the router alone refused a vector')
    for modes, patches, data, what in CONTROLS:
        other, _ = derive(image, patches, data, modes, safe=True)
        base = [r for r in rows if r[2] in modes]
        changed = sum(1 for a, b in zip(base, other) if a != b)
        print('control %-54s %d/%d records change' % (what, changed, len(base)))
        if not changed:
            failures.append('control not detected: %s' % what)
    if args.write:
        ROUTES_TSV.write_text(text)
    elif ROUTES_TSV.read_text() != text:
        failures.append('routes.tsv differs from the derived records')
    if failures:
        print('FAIL')
        for f in failures:
            print('  ' + f)
        return 1
    print('OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
