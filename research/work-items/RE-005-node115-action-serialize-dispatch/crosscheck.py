#!/usr/bin/env python3
"""RE-005 / issue #3912: cross-check the 0x36b1600 arm table against the Action tag tables on main.

Static reads of the pinned node #115 ELF and of committed repository tables only; nothing executes
the node.

  python3 crosscheck.py           check; exits non-zero on any contradiction
  python3 crosscheck.py --write   also rewrite crosscheck.tsv

Our side is re-derived from the ELF (verify.derive_arms).  Every listed dispatcher's index rule
(subtract 0x86; a tag below 0x86 selects index 20) and jump-table targets are re-derived from its own
instructions.  The per-index tables of the other packets and crates are read as committed.
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import re
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
WI = ROOT / 'research/work-items'
sys.path.insert(0, str(ROOT / 'tools'))

_SPEC = importlib.util.spec_from_file_location('re005_action_serialize_verify', PACKET / 'verify.py')
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
import action_tag_serialize_115 as tagtool  # noqa: E402  (RE-010 six-copy decoder, used unmodified)

from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

ARMS, BASE, NICHE = verify.ARMS, verify.TAG_BASE, verify.NICHE_INDEX

# Dispatchers whose per-index table another packet or crate on main records: (label, FDE start, table).
DISPATCHERS = [
    ('0x36b1600 Action::serialize (this packet)', 0x36B1600, 0x799F5C),
    ('0x2bce570 serializer copy (RE-010-action-serialize-tag-dispatch-115)', 0x2BCE570, 0x60974C),
    ('0x36aef70 serializer copy (RE-010-action-serialize-tag-dispatch-115)', 0x36AEF70, 0x799DEC),
    ('0x36b3f80 serializer copy (RE-010-action-serialize-tag-dispatch-115)', 0x36B3F80, 0x79A0CC),
    ('0x4d84400 serializer copy (RE-010-action-serialize-tag-dispatch-115)', 0x4D84400, 0x914824),
    ('0x4d86d80 serializer copy (RE-010-action-serialize-tag-dispatch-115)', 0x4D86D80, 0x914994),
    ('0x4d89700 serializer copy (RE-010-action-serialize-tag-dispatch-115)', 0x4D89700, 0x914B04),
    ('0x36c3180 method dispatcher (action-wire-variant-dispatch-crosswalk-115)', 0x36C3180, 0x79B120),
    ('0x2bda7c0 central router (action-dispatch-router-115, router.rs)', 0x2BDA7C0, 0x609F00),
    ('0x2bdbaa0 direct switch (RE-010-node115-dispatch-switches-aligned)', 0x2BDBAA0, 0x60A360),
    ('0x55f99b0 timed router (action-dispatch-timed-router-115)', 0x55F99B0, None),
    ('0x2bdb5b0 selector (action-dispatch-tag-tables-115)', 0x2BDB5B0, 0x60A080),
    ('0x36c30f0 classifier (action-dispatch-tag-tables-115, admission.rs)', 0x36C30F0, 0x79AFB0),
]
# FDE starts with the form-A/B `Action::serialize` prologue of tools/action_tag_serialize_115.py: the six
# copies that packet decodes, this packet's 0x36b1600 and four more whose full arm tables no packet
# records (RE-005-node115-digest-vote-action-tags reads arms 86/87 of 0x2bc95f0 and 0x4d81e00).
SERIALIZER_COPIES = [0x2BC95F0, 0x2BCBBF0, 0x2BCE570, 0x2BD0EF0, 0x36AEF70, 0x36B1600, 0x36B3F80,
                     0x4D81E00, 0x4D84400, 0x4D86D80, 0x4D89700]
VARIANT_SLICES = (0x644CC40, 0x6467F98)
SWITCH_FDE = {'central': 0x2BDA7C0, 'direct': 0x2BDBAA0, 'timed': 0x55F99B0}  # serde VARIANTS of the type matchers (RE-010-action-type-matcher-115)
R32 = {'eax': 'rax', 'ecx': 'rcx', 'edx': 'rdx', 'ebx': 'rbx', 'esi': 'rsi', 'edi': 'rdi', 'ebp': 'rbp',
       'esp': 'rsp', **{f'r{n}d': f'r{n}' for n in range(8, 16)}}


def require(cond, msg):
    if not cond:
        raise AssertionError(msg)


def reg64(r: str) -> str:
    return R32.get(r, r)


def index_rule(node, start: int) -> dict:
    """Linear trace from the FDE start to the first indirect jmp.

    Every cmov selector on the way is recorded as (base, default): `sub r,0x86` or the byte form
    `lea r32,[x+0x7a]` after `cmp x,0x86` (0x7a = -0x86 mod 256, then `movzx`) supplies tag - base;
    a `mov r32, imm` supplies the default.  The last selector feeds the table read by `movsxd`.
    """
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    end = node.frames[start]['end']
    imm, sub, lea, selectors, table = {}, {}, {}, [], None
    for i in md.disasm(node.read(start, min(end - start, 0x400)), start):
        ops = [o.strip() for o in i.op_str.split(',')]
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        mb = re.fullmatch(r'(\w+), \[(\w+) \+ 0x7a\]', i.op_str)
        if i.mnemonic == 'mov' and len(ops) == 2 and re.fullmatch(r'0x[0-9a-f]+|\d+', ops[1]):
            imm[reg64(ops[0])] = int(ops[1], 0)
        elif i.mnemonic == 'sub' and len(ops) == 2 and ops[1] == hex(BASE):
            sub[reg64(ops[0])] = BASE
        elif i.mnemonic == 'lea' and mb and mb.group(1).startswith('e'):
            sub[reg64(mb.group(1))] = BASE  # byte index, compared with `cmp x, 0x86` before the cmov
        elif i.mnemonic in ('cmovae', 'cmovb'):
            dst, src = (reg64(o) for o in ops)
            # cmovae: dst keeps its default unless tag >= base; cmovb: dst takes src when tag < base.
            sel, dflt = (src, dst) if i.mnemonic == 'cmovae' else (dst, src)
            require(sel in sub and dflt in imm, f'{start:#x}: selector registers {i.op_str}')
            selectors.append((sub[sel], imm[dflt]))
        elif i.mnemonic == 'lea' and m:
            lea[reg64(ops[0])] = i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
        mt = re.fullmatch(r'\w+, dword ptr \[(\w+) \+ \w+\*4\]', i.op_str)
        if i.mnemonic == 'movsxd' and mt and selectors:
            table = lea.get(mt.group(1))
        if i.mnemonic == 'jmp' and not i.op_str.startswith('0x'):
            break
    require(selectors and table is not None, f'{start:#x}: no index rule before the indirect jmp')
    base = {b for b, _ in selectors}
    default = {d for _, d in selectors}
    targets = [table + node.i32(table + 4 * k) for k in range(ARMS)]
    require(all(start <= t < end for t in targets), f'{start:#x}: table entry outside the FDE')
    return dict(base=base.pop() if len(base) == 1 else -1, default=default.pop() if len(default) == 1 else -1,
                selectors=len(selectors), table=table, targets=targets, distinct=len(set(targets)))


def read_tsv(rel: str) -> list[dict]:
    with open(WI / rel, encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def snake(name: str) -> str:
    return re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', name).lower()


def serializer_payload_ok(kind: str, theirs: str) -> bool:
    if kind == 'unit-struct':
        return theirs == '-'
    if kind in ('niche', 'zst-call'):
        return theirs == 'self+0'
    if kind == 'string-field':  # String {cap, ptr, len} at +8: whole pointer or inlined ptr/len words
        return theirs in ('self+8', 'load-u64@self+16,load-u64@self+24')
    return theirs == 'self+8' or re.fullmatch(r'load-u\d+@self\+\d+', theirs) is not None


def router_arg_ok(kind: str, shape: str) -> bool:
    if kind in ('unit-struct', 'zst-call'):
        return shape == 'none'
    if kind == 'niche':
        return shape == 'tag_pointer'
    if kind == 'string-field':
        return shape == 'loads(r8=[24:8],rcx=[16:8])'
    offsets = [int(x) for x in re.findall(r'\[(\d+):\d+\]', shape)]
    return shape == 'tag_pointer_plus_8' or (shape.startswith('loads(') and bool(offsets) and min(offsets) >= 8)


def router_rs_shapes() -> dict:
    """index -> (canonical tag, shape string in the action-dispatch-router-115 arms.tsv notation)."""
    src = (ROOT / 'src/action-dispatch/src/router.rs').read_text(encoding='utf-8')
    out = {}
    for idx, tag, shape, body in re.findall(r'RouterArm \{ index: (\d+), canonical_tag: (0x[0-9a-f]+), handler_va: '
                                            r'0x[0-9a-f]+, arg_shape: ArgShape::(\w+)(?: \{ ([^}]*)\})?', src):
        if shape == 'PayloadLoads':
            m = re.fullmatch(r'rcx_offset: (\d+), rcx_bytes: (\d+), r8: (?:None|Some\(\((\d+), (\d+)\)\)) ', body)
            require(m is not None, f'router.rs arm {idx}: {body}')
            parts = ([f'r8=[{m.group(3)}:{m.group(4)}]'] if m.group(3) else []) + [f'rcx=[{m.group(1)}:{m.group(2)}]']
            text = 'loads(' + ','.join(parts) + ')'
        else:
            text = {'None': 'none', 'TagPointer': 'tag_pointer', 'TagPointerPlus8': 'tag_pointer_plus_8'}[shape]
        out[int(idx)] = (int(tag, 16), text)
    return out


def dispatch_rs_rows() -> dict:
    src = (ROOT / 'src/action-dispatch/src/dispatch.rs').read_text(encoding='utf-8')
    body = src[src.index('handlers! {\n'):]
    return {int(i): (v, t) for i, v, t in re.findall(r'^\s*(\d+) (\w+)\((.*?)\) =>', body, re.M)}


class Tables:
    """Committed tables of the other packets and crates, loaded once."""

    def __init__(self, node):
        src = (ROOT / 'src/action-wire/src/variants.rs').read_text(encoding='utf-8')
        self.consts = {k: int(v, 0) for k, v in re.findall(
            r'pub const (ACTION_TAG_BASE|ACTION_TAG_MAX|VOTE_GLOBAL_NICHE_INDEX): \w+ = (0x[0-9a-f]+|\d+);', src)}
        self.variants = verify.crosswalk_rows()
        self.copies = {}
        for a in read_tsv('RE-010-action-serialize-tag-dispatch-115/arms.tsv'):
            self.copies.setdefault(a['fde_start'], {})[int(a['index'])] = a
        require(len(self.copies) == 6 and all(len(v) == ARMS for v in self.copies.values()), 'RE-010 arms.tsv')
        img = tagtool.Image(node.data)
        mine = tagtool.decode_copy(img, verify.DISPATCH)
        spec = tagtool.default_spec()
        spec['inlined'][(verify.DISPATCH, 'ValidatorL1Stream')] = 'load-u64@self+16,load-u64@self+24'
        self.tool = [(tag, tagtool.byte_serialize(img, mine, tag), tagtool.spec_serialize(spec, tag, verify.DISPATCH))
                     for tag in tagtool.tags_for(ARMS, BASE)]
        # Every FDE that opens with the tool's form-A/B serializer prologue, decoded by the same tool.
        self.all_copies = {}
        for start in sorted(img.fdes):
            try:
                tagtool.prologue(img, start)
            except tagtool.DecodeError:
                continue
            c = tagtool.decode_copy(img, start)
            self.all_copies[start] = [tagtool.byte_serialize(img, c, BASE + k) for k in range(ARMS)]
        self.crosswalk = read_tsv('action-wire-variant-dispatch-crosswalk-115/crosswalk.tsv')
        self.names = read_tsv('RE-010-action-variant-bytes-115/names.tsv')
        self.type_names = read_tsv('RE-010-action-type-matcher-115/names.tsv')
        # serde `VARIANTS: &[&str]` statics read by the two type-name matchers: (ptr, len) pairs whose
        # pointers are R_X86_64_RELATIVE addends; entry 92 is the next static.
        self.slices = {}
        for base in VARIANT_SLICES:
            self.slices[base] = [node.read(node.got[base + 16 * k],
                                           struct.unpack('<Q', node.read(base + 16 * k + 8, 8))[0]).decode()
                                 for k in range(ARMS + 1)]
        self.router = {int(a['index']): a for a in read_tsv('action-dispatch-router-115/arms.tsv')}
        self.router_rs = router_rs_shapes()
        self.timed = {int(a['index']): a for a in read_tsv('action-dispatch-timed-router-115/arms.tsv')}
        self.switches = read_tsv('RE-010-node115-dispatch-switches-aligned/arms.tsv')
        self.admission = {int(a['index']): a for a in read_tsv('action-dispatch-shared-admission-115/handlers.tsv')}
        self.admission_calls = {int(a['arm']): a for a in read_tsv('RE-010-node115-dispatch-admission/calls.tsv')}
        # Callee of every switch call site the aligned packet records, decoded from the ELF: `call rel32`,
        # or `call [rip+slot]` resolved through the slot's R_X86_64_RELATIVE addend.
        self.call_sites = {}
        for s in self.switches:
            if s['call_va'] != '-':
                va = int(s['call_va'], 16)
                b = node.read(va, 6)
                if b[0] == 0xE8:
                    self.call_sites[va] = (va + 5 + struct.unpack('<i', b[1:5])[0], '-')
                elif b[:2] == b'\xff\x15':
                    slot = va + 6 + struct.unpack('<i', b[2:6])[0]
                    self.call_sites[va] = (node.got.get(slot), hex(slot))
        tt = read_tsv('action-dispatch-tag-tables-115/arms.tsv')
        self.selector = {int(a['index']): a for a in tt if a['function'] == 'selector'}
        self.classifier = {int(a['index']): a for a in tt if a['function'] == 'classifier'}
        self.dispatch_rs = dispatch_rs_rows()
        self.digest_tags = read_tsv('RE-005-node115-digest-vote-action-tags/dispatch.tsv')
        adm = (ROOT / 'src/action-dispatch/src/admission.rs').read_text(encoding='utf-8')
        self.multisig_index = int(re.search(r'pub const MULTISIG_ARM_INDEX: usize = (\d+);', adm).group(1))
        # Index/name pairs the action-dispatch docs state, e.g. "`2` (`batchModify`)" or "index `52` (`MultiSig`)".
        rtr = (ROOT / 'src/action-dispatch/src/router.rs').read_text(encoding='utf-8')
        self.doc_pairs = [(f, int(i), n) for f, s in (('router.rs', rtr), ('admission.rs', adm))
                          for i, n in re.findall(r'`(\d+)` \(`(\w+)`\)', s)]
        m = re.search(r'\(([^)]*)\)\.\npub const NO_0X120_HANDLER_INDICES: \[usize; 4\] = \[([\d, ]+)\];', adm)
        self.doc_pairs += [('admission.rs', int(i), n.strip(' `'))
                           for i, n in zip(m.group(2).split(','), m.group(1).split(','))]


def cross_check(t: Tables, ours: list[dict], rules: dict) -> tuple[list[dict], list[str], dict]:
    """Compare `ours` with every table; return per-index rows, contradictions and per-source counts."""
    bad, counts = [], {}
    rows = [{'index': r['index'], 'tag': r['tag'], 'variant_ident': r['variant_ident'],
             'wire_name': r['wire_name'], 'kind': r['kind']} for r in ours]

    def tally(source, ok, detail):
        counts.setdefault(source, [0, 0])[0 if ok else 1] += 1
        if not ok:
            bad.append(f'{source}: {detail}')

    def mark(source, k, ok, detail=''):
        rows[k][source] = '=' if ok else f'MISMATCH {detail}'
        tally(source, ok, f'index {k}: {detail}')

    for label, start, _ in DISPATCHERS:  # 1. index rule of every dispatcher, from its instructions
        r = rules[start]
        tally('index rule (13 dispatchers)', (r['base'], r['default']) == (BASE, NICHE),
              f'{label}: base {r["base"]:#x} default {r["default"]}')
    tally('variants.rs constants', t.consts == {'ACTION_TAG_BASE': BASE, 'ACTION_TAG_MAX': BASE + ARMS - 1,
                                                'VOTE_GLOBAL_NICHE_INDEX': NICHE}, str(t.consts))
    for k, (idx, tag, name, wire) in enumerate(t.variants):  # 2. src/action-wire variants.rs
        mark('variants.rs', k, (int(idx), int(tag, 16), name, wire) ==
             (k, BASE + k, ours[k]['variant_ident'], ours[k]['wire_name']), f'{name}/{wire}')
    for k, r in enumerate(ours):  # 3. the six RE-010 serializer copies
        good = all((a[k]['enum'], a[k]['rust_variant'], a[k]['tag_key'], a[k]['wire_name']) ==
                   ('Action', r['variant_ident'], 'type', r['wire_name'])
                   and (a[k]['unit_struct'] if a[k]['unit_struct'] != '-' else '') == r['unit_name']
                   and serializer_payload_ok(r['kind'], a[k]['payload']) for a in t.copies.values())
        mark('RE-010 six serializer copies', k, good,
             ';'.join(f"{c}:{a[k]['rust_variant']}/{a[k]['payload']}" for c, a in t.copies.items()))
    for tag, got, want in t.tool:  # 4. this copy decoded by the RE-010 tool, every reachable tag word
        if got == ('outside-table',) or want == ('outside-table',):
            tally('RE-010 tool decode of 0x36b1600', got == want and tag == BASE + ARMS, f'tag {tag:#x}: {got}')
            continue
        k = got[0]
        r = ours[k]
        tally('RE-010 tool decode of 0x36b1600',
              got == want and k == (tag - BASE if tag >= BASE else NICHE)
              and got[1:5] == ('Action', r['variant_ident'], 'type', r['wire_name'])
              and serializer_payload_ok(r['kind'], got[5]) and (got[6] if got[6] != '-' else '') == r['unit_name'],
              f'tag {tag:#x}: {got} vs {want}')
    tally('form-A/B serializer copies found', sorted(t.all_copies) == SERIALIZER_COPIES,
          ' '.join(hex(s) for s in t.all_copies))
    for k, r in enumerate(ours):  # 4b. all eleven same-shape copies, names and payload position
        good = all(c[k][1:5] == ('Action', r['variant_ident'], 'type', r['wire_name'])
                   and serializer_payload_ok(r['kind'], c[k][5]) and (c[k][6] if c[k][6] != '-' else '') == r['unit_name']
                   for c in t.all_copies.values())
        mark('11 serializer copies (RE-010 tool)', k, good,
             ';'.join(f'{s:#x}:{c[k][2]}/{c[k][5]}' for s, c in t.all_copies.items()))
    for row in t.crosswalk:  # 5. method dispatcher 0x36c3180
        k = int(row['index'])
        mark('crosswalk 0x36c3180', k, (row['rust_variant'], row['serde_wire_name']) ==
             (ours[k]['variant_ident'], ours[k]['wire_name'])
             and int(row['target_va'], 16) == rules[0x36C3180]['targets'][k],
             f"{row['rust_variant']}/{row['serde_wire_name']}")
    copies = sorted({n['copy'] for n in t.names})  # 6. visit_bytes deserializer matchers (wire -> index)
    tcopies = sorted({n['copy'] for n in t.type_names})
    for k, r in enumerate(ours):
        got = {n['copy']: int(n['index']) for n in t.names if n['wire_name'] == r['wire_name']}
        mark('visit_bytes 5 deserializer copies', k, got == {c: k for c in copies}, str(got))
        got = {n['copy']: int(n['index']) for n in t.type_names if n['wire_name'] == r['wire_name']}
        mark('type-matcher 2 copies', k, got == {c: k for c in tcopies}, str(got))
        got = {hex(b): s[k] for b, s in t.slices.items()}
        mark('serde VARIANTS slices (ELF)', k, set(got.values()) == {r['wire_name']}, str(got))
    for b, s in t.slices.items():
        tally('serde VARIANTS slices (ELF)', s[ARMS] == f'variant index 0 <= i < {ARMS}', f'{b:#x}[{ARMS}] {s[ARMS]!r}')
    for k, r in enumerate(ours):  # 7. routers, switches, selector, classifier
        a = t.router[k]
        mark('router-115 0x2bda7c0', k, int(a['tag'], 16) == BASE + k and router_arg_ok(r['kind'], a['fourth_argument'])
             and int(a['handler_va'], 16) > 0, f"{a['fourth_argument']} vs {r['kind']}")
        tag, shape = t.router_rs[k]
        mark('router.rs ROUTER_ARMS', k, tag == BASE + k and shape == a['fourth_argument']
             and router_arg_ok(r['kind'], shape), f'{shape} vs {r["kind"]}')
        a = t.timed[k]
        no_plus8 = a['shape'] in ('const_ok', 'noargs_rsp', 'copy_desc_noadd', 'guard64')
        mark('timed-router-115 0x55f99b0', k, int(a['tag'], 16) == BASE + k
             and no_plus8 == (r['kind'] in ('unit-struct', 'niche', 'zst-call')), f"{a['shape']} vs {r['kind']}")
        sw = {s['switch']: s for s in t.switches if int(s['index']) == k}
        want = snake(r['variant_ident'])
        sites = all(int(s['arm_va'], 16) == rules[SWITCH_FDE[name]]['targets'][k]
                    and (s['call_va'] == '-' or t.call_sites.get(int(s['call_va'], 16)) ==
                         (int(s['callee_va'], 16), s['slot_va']))
                    for name, s in sw.items())
        mark('dispatch-switches-aligned', k, {n: s['variant'] for n, s in sw.items()} ==
             {'central': want, 'direct': want, 'timed': want} and sites
             and sw['central']['callee_va'] == t.router[k]['handler_va'], str({n: s['variant'] for n, s in sw.items()}))
        adm, calls = t.admission[k], t.admission_calls[k]
        mark('admission handlers', k, int(adm['tag'], 16) == BASE + k
             and adm['handler_va'] == calls['start'] == t.router[k]['handler_va'],
             f"{adm['handler_va']}/{calls['start']} vs router {t.router[k]['handler_va']}")
        sel, cls = t.selector[k], t.classifier[k]
        mark('tag-tables selector+classifier', k,
             int(sel['tag'], 16) == BASE + k and int(cls['tag'], 16) == BASE + k
             and int(sel['table_target'], 16) == rules[0x2BDB5B0]['targets'][k]
             and int(cls['table_target'], 16) == rules[0x36C30F0]['targets'][k]
             and (sel['kind'] != 'fwd8' or r['kind'] == 'call')
             and (r['kind'] not in ('unit-struct', 'niche', 'zst-call') or sel['kind'] == 'empty'),
             f"{sel['kind']}/{cls['kind']} vs {r['kind']}")
        name, ty = t.dispatch_rs[k]  # 8. src/action-dispatch dispatch.rs handlers! table
        ty_ok = ((ty == '()') == (r['kind'] in ('unit-struct', 'zst-call')) and (ty == 'V') == (r['kind'] == 'niche')
                 and (r['kind'] != 'string-field' or ty == '[u64; 3]'))
        mark('dispatch.rs handlers!', k, name == r['variant_ident'] and ty_ok, f'{name}({ty}) vs {r["kind"]}')
    for d in t.digest_tags:  # 9. digest-vote tags and the admission MultiSig index
        k = int(d['tag'], 16) - BASE
        tally('digest-vote-action-tags', d['label'] == ours[k]['variant_ident'], f"{d['fde']} {d['tag']} {d['label']}")
    k = t.multisig_index
    tally('admission.rs MULTISIG_ARM_INDEX', (ours[k]['variant_ident'], ours[k]['tag']) == ('MultiSig', '0xba'), str(k))
    for f, k, name in t.doc_pairs:
        tally('router.rs/admission.rs doc index names', name in (ours[k]['variant_ident'], ours[k]['wire_name']),
              f'{f}: {k} {name}')
    return rows, bad, counts


def controls(t: Tables, ours: list[dict], rules: dict) -> tuple[int, int, int]:
    """Wrong names, wrong payload kinds and wrong default indices must all produce contradictions."""
    swaps = kinds = defaults = 0
    for a in range(ARMS - 1):
        s = [dict(r) for r in ours]
        for f in ('variant_ident', 'wire_name'):
            s[a][f], s[a + 1][f] = s[a + 1][f], s[a][f]
        require(cross_check(t, s, rules)[1], f'swap of arms {a},{a + 1} accepted')
        swaps += 1
    for k, kind in ((0, 'call'), (5, 'call'), (20, 'call'), (22, 'call'), (64, 'call'), (72, 'call'),
                    (20, 'zst-call'), (64, 'niche'), (1, 'zst-call'), (52, 'niche')):
        s = [dict(r) for r in ours]
        s[k]['kind'] = kind
        if kind != 'unit-struct':
            s[k]['unit_name'] = ''
        require(cross_check(t, s, rules)[1], f'kind {kind} for arm {k} accepted')
        kinds += 1
    for start in rules:
        r = {s: dict(v) for s, v in rules.items()}
        r[start]['default'] = NICHE + 1
        require(cross_check(t, ours, r)[1], f'default change at {start:#x} accepted')
        defaults += 1
    return swaps, kinds, defaults


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    node = verify.Node()
    ours = verify.derive_arms(node)
    require(ours == verify.gen_source.load(PACKET / 'arms.tsv'), 'arms.tsv differs from the ELF')
    rules = {start: index_rule(node, start) for _, start, _ in DISPATCHERS}
    for label, start, table in DISPATCHERS:
        require(table is None or rules[start]['table'] == table, f'{label}: table {rules[start]["table"]:#x}')
    require(rules[verify.DISPATCH]['targets'] == [int(r['arm_va'], 16) for r in ours], 'our arm addresses')
    t = Tables(node)
    rows, bad, counts = cross_check(t, ours, rules)
    cols = list(rows[0])
    text = '\t'.join(cols) + '\n' + ''.join('\t'.join(r.get(c, '') for c in cols) + '\n' for r in rows)
    path = PACKET / 'crosscheck.tsv'
    if args.write:
        path.write_text(text, encoding='utf-8')
    for label, start, _ in DISPATCHERS:
        r = rules[start]
        print(f'index rule {label}: {r["selectors"]} selector(s) tag - {r["base"]:#x}, below -> {r["default"]}; '
              f'table {r["table"]:#x}, {ARMS} entries -> {r["distinct"]} distinct targets')
    for src, (ok, ko) in counts.items():
        print(f'{src}: {ok} agree, {ko} contradict')
    if bad:
        print('CONTRADICTIONS:')
        for b in bad:
            print('  ' + b)
        raise SystemExit(1)
    require(path.read_text(encoding='utf-8') == text, 'crosscheck.tsv is stale (run with --write)')
    swaps, kinds, defaults = controls(t, ours, rules)
    print(f'PASS: no contradictions; negative controls rejected: {swaps} adjacent name swaps, '
          f'{kinds} arm-kind changes, {defaults} default-index changes')


if __name__ == '__main__':
    main()
