#!/usr/bin/env python3
"""Byte witnesses for cargo features of vendored crates in node 115 (Refs 11389).

Each check reads artifacts/node/115/hl-node only (no execution). It prints one TSV row per
feature: crate, feature, state, witness. --check compares the rows with features.tsv.
"""
import hashlib
import json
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


def relative(data, secs_list, va):
    """Addend of the R_X86_64_RELATIVE relocation at va, or None."""
    for sec in secs_list:
        if sec['name'] == '.rela.dyn':
            blob = data[sec['offset']:sec['offset'] + sec['size']]
            for i in range(0, len(blob), 24):
                off, info, add = struct.unpack_from('<QQq', blob, i)
                if off == va and info & 0xffffffff == 8:
                    return add
    return None


def tokio_parking_lot(data, segs):
    """tokio runtime/park.rs code calls parking_lot RawMutex::unlock_slow through its GOT slot."""
    sys.path.insert(0, str(ROOT / 'tools'))
    from elf_index import sections
    secs_list = sections(data)
    slot, target, caller = 0x64e0f38, 0x5bb5650, (0x5cfdb90, 0x5cfdcd1)
    if relative(data, secs_list, slot) != target:
        return False, 'GOT slot does not hold unlock_slow'
    shard = json.loads((ROOT / 'research/byte-windows/dep-vendored-crates-01.json').read_text())
    label = [w.get('label', '') for w in shard['windows'] if w.get('start') == target]
    if not label or 'RawMutex11unlock_slow' not in label[0] or 'parking_lot' not in label[0]:
        return False, 'no registered parking_lot unlock_slow window at the target'
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    lo, hi, off = [sg for sg in segs if sg[0] <= caller[0] < sg[1]][0]
    calls, paths = 0, set()
    for ins in md.disasm(data[off + caller[0] - lo:off + caller[1] - lo], caller[0]):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                ea = ins.address + ins.size + op.mem.disp
                if ea == slot and ins.mnemonic in ('call', 'jmp'):
                    calls += 1
                ptr = relative(data, secs_list, ea)
                fo = [sg for sg in segs if sg[0] <= ea < sg[1]]
                if ptr is None or not fo:
                    continue
                ln, = struct.unpack_from('<Q', data, fo[0][2] + ea + 8 - fo[0][0])
                po = [sg for sg in segs if sg[0] <= ptr < sg[1]]
                if po and 4 < ln < 300:
                    txt = data[po[0][2] + ptr - po[0][0]:po[0][2] + ptr - po[0][0] + ln]
                    if txt.endswith(b'tokio/src/runtime/park.rs'):
                        paths.add('tokio/src/runtime/park.rs')
    ok = calls >= 1 and bool(paths)
    return ok, (f'GOT 0x64e0f38 RELATIVE -> 0x5bb5650 (registered parking_lot RawMutex::unlock_slow); '
                f'0x5cfdb90 (Location {",".join(sorted(paths)) or "none"}) calls it x{calls}; '
                'tokio loom/std/mod.rs takes Mutex/Condvar from parking_lot only under cfg(feature=parking_lot)')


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
    tp, why = tokio_parking_lot(data, segs)
    rows.append(('tokio 1.53.1', 'parking_lot', 'on' if tp else 'unknown', why))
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
