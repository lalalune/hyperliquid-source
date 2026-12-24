#!/usr/bin/env python3
"""Byte witnesses for cargo features of vendored crates in node 115 (Refs 11389).

Each check reads artifacts/node/115/hl-node only (no execution). It prints one TSV row per
feature: crate, feature, state, witness. --check compares the rows with features.tsv.
"""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HERE = Path(__file__).resolve().parent


def load():
    data = BIN.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        sys.exit('wrong binary')
    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    segs = []
    for i in range(phnum):
        p_type, _f, off, va, _pa, filesz, _m, _a = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
        if p_type == 1:
            segs.append((va, va + filesz, off))
    return data, segs


def insns(data, segs, start, end):
    for lo, hi, off in segs:
        if lo <= start and end <= hi:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            md.syntax = capstone.CS_OPT_SYNTAX_INTEL
            return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(data[off + start - lo:off + end - lo], start)]
    raise SystemExit('address not mapped')


def seq(code, want):
    """True when the instruction texts in want occur as one consecutive run."""
    text = [f'{m} {o}'.strip() for _a, m, o in code]
    return any(text[i:i + len(want)] == want for i in range(len(text) - len(want) + 1))


def main():
    data, segs = load()
    rows = []
    n = data.count
    raw = n(b'$serde_json::private::RawValue')
    rows.append(('serde_json', 'raw_value', 'on' if raw else 'unknown',
                 f'string $serde_json::private::RawValue x{raw} (raw.rs TOKEN, module gated by lib.rs cfg(feature=raw_value))'))
    num = n(b'$serde_json::private::Number')
    rows.append(('serde_json', 'arbitrary_precision', 'off (inference)' if num == 0 else 'on',
                 f'string $serde_json::private::Number x{num} (number.rs TOKEN, cfg(feature=arbitrary_precision))'))
    rd = insns(data, segs, 0x4e28680, 0x4e28bcb)
    dv = insns(data, segs, 0x148a610, 0x148a821)
    po = seq(rd, ['imul rcx, rbx, 0x68']) and seq(dv, ['lea r15, [rdi + 0x48]']) and seq(dv, ['add r15, 0x68'])
    rows.append(('serde_json', 'preserve_order', 'on' if po else 'unknown',
                 'Map::deserialize_any 0x4e28680 imul rcx,rbx,0x68 and drop Value 0x148a610 lea r15,[rdi+0x48] / add r15,0x68: '
                 'Value 72 B, indexmap Bucket<String,Value> 104 B (BTreeMap-backed Value is 32 B)'))
    ds = insns(data, segs, 0x1e37490, 0x1e37805)
    ud = seq(ds, ['cmp byte ptr [r14 + 0x48], 0', 'jne 0x1e37536', 'movzx ecx, byte ptr [r14 + 0x49]', 'test cl, cl',
                  'je 0x1e3778f', 'dec cl', 'mov byte ptr [r14 + 0x49], cl']) and         seq(ds, ['cmp byte ptr [r14 + 0x48], 0', 'jne 0x1e376bc', 'movzx eax, byte ptr [r14 + 0x49]', 'cmp al, 0xff'])
    rows.append(('serde_json', 'unbounded_depth', 'on' if ud else 'unknown',
                 'deserialize_seq 0x1e37490: cmp byte [r14+0x48],0 (disable_recursion_limit) guards dec/inc of '
                 'remaining_depth [r14+0x49] (de.rs if_checking_recursion_limit, cfg(feature=unbounded_depth))'))
    sib = n(b"Found argument '") + n(b"For more information try ")
    sug = n(b'Did you mean') + n(b'If you believe you received this message in error')
    rows.append(('clap 2.34.0', 'suggestions', 'off' if sug == 0 and sib else 'unknown',
                 f'suggestion-only messages x{sug} (suggestions.rs Did you mean, errors.rs invalid_subcommand); '
                 f'sibling errors.rs messages x{sib}'))
    rst = n(b'\x1b[0m')
    rows.append(('clap 2.34.0', 'color', 'off' if rst == 0 and sib else 'unknown',
                 f'ansi_term RESET ESC[0m x{rst} (fmt.rs paints with ansi_term only under cfg(feature=color))'))
    out = ''.join('\t'.join(r) + '\n' for r in rows)
    if '--check' in sys.argv:
        old = (HERE / 'features.tsv').read_text().split('\n', 1)[1]
        if old != out:
            sys.exit('features.tsv differs')
        print('features.tsv reproduces')
    else:
        sys.stdout.write('crate\tfeature\tstate\twitness\n' + out)


if __name__ == '__main__':
    main()
