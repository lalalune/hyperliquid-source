#!/usr/bin/env python3
"""Field policy of the #115 node_config.json decoder and the run-validator checks built on it.

Re-derives from the pinned ELF: the JSON visitor of struct ValidatorConfig (0x52633c0) requires only `key`,
defaults `sentry_ips` to an empty vector, rejects either field twice and more than two sentry addresses; the
key goes through the impl-serde fixed-hash visitor 0x4ef71b0 (one lowercase 0x stripped, exactly 64 bytes);
and the literals the Rust run-validator block repeats (node_config.json path suffix, the hl_node.rs:453
assertion text). Then it cross-checks those literals against src/hl-node/src/validator_config.rs.
The binary is only read. Corruption controls must be rejected.

    python3 research/work-items/RE-012-i3927-validator-config-policy/verify.py [--write]
"""

import hashlib
import json
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs, x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index  # noqa: E402
import fde_extents  # noqa: E402

BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUST = ROOT / 'src/hl-node/src/validator_config.rs'

VISITOR = 0x52633C0          # struct ValidatorConfig, serde_json
STR_DESER = 0x525F7D0        # serde_json deserialize_str for the key
HEX_VISIT = 0x4EF71B0        # impl-serde deserialize_check_len visit_str
FROM_HEX_GOT = 0x64E0BD0     # from_hex_raw
FIELD_NAMES = 0x92046A       # "key" "sentry_ips" "struct ValidatorConfig with 2 elements"
MISSING = 0x4325C4           # pieces: "missing field `" arg "`"
DUPLICATE = 0x43351A         # pieces: "duplicate field `" arg "`"
SENTRY_LIMIT = 0x937BE8      # 37 bytes
DEFAULT_AT = 0x5263871       # cmove block giving Vec::new() when sentry_ips is absent
ASSERTION = 0x605EA0         # 0xb4 bytes passed to core::panicking::panic at 0x2aee5d9
ASSERT_SITES = {0x2AEE5D9: 0x2AEE5E7, 0x2CB9B3E: None}
PATH_TEMPLATE = 0x4415B4     # format pieces: arg, "/hyperliquid_data/node_config.json"


class Fail(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Fail(msg)


class Elf:
    def __init__(self, data):
        self.data = data
        self.secs = [s for s in elf_index.sections(data) if s['type'] != 8 and s['size']]

    def off(self, va):
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise Fail(f'unmapped VA {va:#x}')

    def read(self, va, n):
        o = self.off(va)
        return self.data[o:o + n]


def fde_of(ordered, va):
    for f in ordered:
        if f['start'] <= va < f['end']:
            return f['start'], f['end']
    raise Fail(f'no FDE contains {va:#x}')


def disasm(elf, start, end):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    md.skipdata = True
    return list(md.disasm(elf.read(start, end - start), start))


def rip_target(insn):
    for op in insn.operands:
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
            return insn.address + insn.size + op.mem.disp
    return None


def text(i):
    return f'{i.mnemonic} {i.op_str}'


def lea_refs(insns, target):
    return [k for k, i in enumerate(insns) if i.mnemonic == 'lea' and rip_target(i) == target]


def name_before(insns, k, window=12):
    """The (pointer, length) field-name pair stored before a format call at index k."""
    ptr = length = None
    for i in insns[max(0, k - window):k]:
        if i.mnemonic == 'lea' and rip_target(i) in (FIELD_NAMES, FIELD_NAMES + 3):
            ptr = rip_target(i)
        if i.mnemonic == 'mov' and i.op_str.startswith('qword ptr [rsp + 0xc8], '):
            length = int(i.op_str.split(', ')[1], 16)
    return ptr, length


def check(data, ordered):
    rec = {}
    elf = Elf(data)
    names = elf.read(FIELD_NAMES, 3 + 10 + 38)
    need(names == b'keysentry_ipsstruct ValidatorConfig with 2 elements', f'field names {names!r}')

    start, end = fde_of(ordered, VISITOR)
    need(start == VISITOR, f'visitor FDE starts at {start:#x}')
    rec['visitor_fde'] = [hex(start), hex(end)]
    insns = disasm(elf, start, end)
    need(sum(i.size for i in insns) == end - start, 'visitor does not decode linearly')
    need(elf.read(MISSING + 1, 15) == b'missing field `', 'missing-field template')
    need(elf.read(DUPLICATE + 1, 17) == b'duplicate field `', 'duplicate-field template')

    missing = [name_before(insns, k) for k in lea_refs(insns, MISSING)]
    need(missing == [(FIELD_NAMES, 3)], f'missing field names {missing}')
    dup = sorted(name_before(insns, k) for k in lea_refs(insns, DUPLICATE))
    need(dup == [(FIELD_NAMES, 3), (FIELD_NAMES + 3, 10)], f'duplicate field names {dup}')
    rec['missing_field'] = ['key']
    rec['duplicate_field'] = ['key', 'sentry_ips']

    # No reference to any "unknown field" template: unknown keys are skipped.
    unknown_vas = set()
    pos = 0
    while (pos := data.find(b'unknown field `', pos)) >= 0:
        for s in elf.secs:
            if s['offset'] <= pos < s['offset'] + s['size']:
                unknown_vas.add(s['address'] + pos - s['offset'] - 1)
        pos += 1
    need(unknown_vas, 'unknown-field template not found')
    hits = [hex(i.address) for i in insns if rip_target(i) is not None and
            any(abs(rip_target(i) - v) <= 1 for v in unknown_vas)]
    need(not hits, f'unknown-field template referenced at {hits}')
    rec['unknown_field_templates_seen'] = len(unknown_vas)

    limit = elf.read(SENTRY_LIMIT, 37)
    need(limit == b'SentryIps can only have at most 2 IPs', f'sentry limit {limit!r}')
    sites = lea_refs(insns, SENTRY_LIMIT)
    need(len(sites) == 2 and all(text(insns[k + 1]) == 'mov esi, 0x25' for k in sites), 'sentry limit sites')
    need(sum(text(i) == 'cmp rax, 3' for i in insns) >= 2, 'sentry length test')
    rec['sentry_limit_sites'] = [hex(insns[k].address) for k in sites]

    k = next(n for n, i in enumerate(insns) if i.address == DEFAULT_AT)
    window = [text(i) for i in insns[k - 1:k + 8]]
    want = ['xor eax, eax', 'mov r15, qword ptr [rsp + 8]', 'cmp r15, rcx', 'cmove r15, rax',
            'mov ecx, 1', 'cmove r13, rcx', 'mov rbx, qword ptr [rsp + 0xd8]', 'cmove rbx, rax']
    need(window[:8] == want, f'default block {window}')
    rec['sentry_default'] = 'absent (cap word i64::MIN) -> cap 0, ptr 1, len 0: Vec::<Ipv4Addr>::new()'

    # The key: serde_json deserialize_str (only a '"' string) into the fixed-hash visitor.
    s_start, s_end = fde_of(ordered, STR_DESER)
    sins = disasm(elf, s_start, s_end)
    need(any(text(i) == 'cmp r8, 0x22' for i in sins), 'deserialize_str quote test')
    need(any(i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm == HEX_VISIT
             for i in sins), 'deserialize_str does not call the hex visitor')
    h_start, h_end = fde_of(ordered, HEX_VISIT)
    hins = disasm(elf, h_start, h_end)
    htext = [text(i) for i in hins]
    for want in ['cmp rdx, 2', 'cmp word ptr [rsi], 0x7830', 'add rdx, -2', 'mov r9d, 2', 'lea rcx, [r8 + r8]',
                 'cmp rdx, rcx']:
        need(want in htext, f'hex visitor lacks {want!r}')
    need(any(i.mnemonic == 'call' and rip_target(i) == FROM_HEX_GOT for i in hins), 'from_hex_raw call')
    rec['key_decoder'] = {'deserialize_str': hex(s_start), 'visit_str': [hex(h_start), hex(h_end)],
                          'prefix': '0x (word 0x7830, lowercase only)', 'length': 'exactly 2*32 after the prefix'}

    # Literals repeated by the Rust model.
    need(elf.read(PATH_TEMPLATE, 36) == b'\xc0\x22/hyperliquid_data/node_config.json', 'path template')
    assertion = elf.read(ASSERTION, 0xB4).decode()
    need(assertion.startswith('assertion failed: !write_trades'), 'assertion text')
    p_start, p_end = fde_of(ordered, 0x2AEE5D9)
    pins = disasm(elf, 0x2AEE5D9, 0x2AEE5F2)
    need([text(i) for i in pins][:3] == ['lea rdi, [rip - 0x24e8740]', 'lea rdx, [rip + 0x3959951]', 'mov esi, 0xb4'],
         'assertion panic site')
    rec['assertion'] = {'text_va': hex(ASSERTION), 'length': 0xB4, 'site': '0x2aee5d9', 'poller_fde': [hex(p_start), hex(p_end)]}
    return rec, assertion


def rust_literals():
    src = RUST.read_text(encoding="utf-8")
    m = re.search(r'pub const WRITE_ASSERTION: &str = "((?:[^"\\]|\\.)*)";', src)
    need(m is not None, 'WRITE_ASSERTION not found in the Rust model')
    rust = m.group(1).encode().decode('unicode_escape')
    need('format!("{cham_dir}/hyperliquid_data/node_config.json")' in src, 'Rust path template differs')
    need('"SentryIps can only have at most 2 IPs"' in src, 'Rust sentry message differs')
    return rust


def mutate(data, va, old, new, elf):
    o = elf.off(va)
    need(data[o:o + len(old)] == old, f'control precondition at {va:#x}')
    return data[:o] + new + data[o + len(old):]


def main():
    data = BINARY.read_bytes()
    need(hashlib.sha256(data).hexdigest() == SHA256, 'target digest mismatch')
    _, ordered, _ = fde_extents.fde_extents(data)
    rec, assertion = check(data, ordered)
    rust = rust_literals()
    need(rust == assertion, 'Rust WRITE_ASSERTION differs from the #115 literal')
    rec['rust_cross_check'] = 'WRITE_ASSERTION, node_config.json path and sentry message equal the #115 bytes'

    elf = Elf(data)
    controls = [
        ('missing-field name length 3 -> 10 (sentry_ips required)', 0x5263E39,
         bytes.fromhex('48c78424c800000003000000'), bytes.fromhex('48c78424c80000000a000000')),
        ('fixed-hash prefix 0x7830 -> 0x5830 ("0X")', 0x4EF71BA, bytes.fromhex('66813e3078'), bytes.fromhex('66813e3058')),
        ('sentry default pointer 1 -> 4', 0x526387D, bytes.fromhex('b901000000'), bytes.fromhex('b904000000')),
        ('sentry limit length 0x25 -> 0x24', 0x52636CC, bytes.fromhex('be25000000'), bytes.fromhex('be24000000')),
        ('assertion text byte changed', ASSERTION + 18, b'!', b'?'),
    ]
    results = []
    for name, va, old, new in controls:
        bad = mutate(data, va, old, new, elf)
        try:
            _, text_bad = check(bad, ordered)
            if text_bad != rust:
                raise Fail('assertion literal differs from the Rust model')
        except (Fail, StopIteration) as err:
            results.append({'control': name, 'patch_va': hex(va), 'outcome': f'rejected: {err}'})
            continue
        raise SystemExit(f'FAIL: control accepted: {name}')
    rec['corruption_controls'] = results
    rec['target'] = {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256}

    out = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    path = HERE / 'records.json'
    if '--write' in sys.argv:
        path.write_text(out, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != out:
        print('FAIL: records.json differs; rerun with --write after review')
        return 1
    print(f'OK: key required, sentry_ips default empty, 2 duplicate checks, sentry limit at {len(rec["sentry_limit_sites"])} sites, '
          f'fixed-hash key visitor, literals equal the Rust model; {len(results)}/{len(controls)} controls rejected')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Fail as err:
        print(f'FAIL: {err}')
        sys.exit(1)
