"""Static checks for the node 115 core L1 RocksDB open at 0x57c6530 (2,948 B)
and the rust-rocksdb 0.21 open path it shares with the exported copy at 0x5828160.

Reads the captured binary as bytes only; nothing is executed.
"""
from __future__ import annotations

import hashlib, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
BIN = REPO / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CORE, CORE_END = 0x57C6530, 0x57C70B4
OTHER, OTHER_END = 0x5828160, 0x58287C0
RAW, RAW_END = 0x5828940, 0x5828A2E
EXPECT_CALLERS = {
    0x57C6530: [0x543E63E],
    0x5828160: [0x5A65489],
    0x5828940: [0x57C69B4, 0x5828483],
    0x5B9AE60: [0x57C683B, 0x5828228],
    0x5C409D0: [0x2A0DF4A, 0x2A0E4F5, 0x3D5FAAD, 0x57C6A50, 0x5828615],
    0x57E2FE0: [0x57C6AF7, 0x57C7035],
}
FDE = {CORE: 2948, OTHER: 1632, RAW: 238, 0x5B9AE60: 643, 0x5C409D0: 416}


def text():
    d = BIN.read_bytes()
    assert hashlib.sha256(d).hexdigest() == SHA, 'target digest mismatch'
    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3A)
    secs = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
    stro = secs[shstrndx][4]
    for s in secs:
        nm = d[stro + s[0]:d.index(b'\0', stro + s[0])]
        if nm == b'.text':
            return d[s[4]:s[4] + s[5]], s[3]
    raise SystemExit('no .text')


def callers(t, base, targets):
    out = {x: [] for x in targets}
    for m in re.finditer(b'\xe8', t):
        j = m.start()
        if j + 5 > len(t):
            break
        dst = base + j + 5 + struct.unpack_from('<i', t, j + 1)[0]
        if dst in out:
            out[dst].append(base + j)
    return out


def dis(a, b):
    r = subprocess.run(['objdump', '-d', '-M', 'intel', '--no-show-raw-insn', '--start-address=%d' % a,
                        '--stop-address=%d' % b, str(BIN)], capture_output=True, text=True, check=True).stdout
    rows = []
    for ln in r.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\t(.*)$', ln)
        if m:
            ins = re.sub(r'\s+', ' ', re.sub(r'<[^>]*>|#.*', '', m.group(2))).strip()
            rows.append((int(m.group(1), 16), ins))
    return rows


def fde_state():
    idx = REPO / 'work/index/node-115-fde.tsv'
    if not idx.exists():
        return 'not checked (run make fde-index)'
    seen = {}
    for ln in idx.read_text().splitlines():
        p = ln.split('\t')
        if len(p) > 2 and p[0].startswith('0x') and int(p[0], 16) in FDE:
            seen[int(p[0], 16)] = int(p[2])
    assert seen == FDE, seen
    return 'checked (5 FDE starts and sizes)'


def main():
    t, base = text()
    got = callers(t, base, EXPECT_CALLERS)
    for k, v in EXPECT_CALLERS.items():
        assert got[k] == v, (hex(k), [hex(x) for x in got[k]])
    core = dis(CORE, CORE_END)
    ins = [i for _a, i in core]
    at = {a: i for a, i in core}
    assert at[0x57C699F] == 'mov rsi,QWORD PTR [rsp+0x98]' and at[0x57C69A7] == 'lea rdi,[rsp+0xa0]', 'open_raw arg 2 is Options.inner'
    assert at[0x57C69AF] == 'mov rdx,QWORD PTR [rsp+0x8]' and at[0x57C69B4] == 'call 5828940', 'open_raw arg 3 is the cpath'
    assert at[0x57C6816] == 'mov QWORD PTR [rsp+0x198],0x8' and at[0x57C6822] == 'mov QWORD PTR [rsp+0x1a0],0x8', 'empty CF slice'
    assert at[0x57C6957] == 'mov DWORD PTR [rsp+0xa0],0x1ff' and at[0x57C6962] == 'mov BYTE PTR [rsp+0xa4],0x1', 'DirBuilder 0o777 recursive'
    for imm in ('mov edi,0x4000', 'mov esi,0x8000', 'mov esi,0x8000000', 'mov esi,0x1', 'call 5a007c0'):
        assert imm in ins, imm
    oth = [i for _a, i in dis(OTHER, OTHER_END)]
    assert sum(1 for i in oth if i == 'call 5828940') == 1 and 'call 5b9ae60' in oth and 'call 5c409d0' in oth
    raw = [i for _a, i in dis(RAW, RAW_END)]
    gotc = [i for i in raw if i.startswith('call QWORD PTR [rip+')]
    assert len(gotc) == 8 and gotc[0] == 'call QWORD PTR [rip+0xcbe61c]', gotc
    assert not any('rcx' in i or 'ecx' in i for i in raw[:12]), 'no access-type argument read on entry'
    print('STATIC PASS: FDE ' + fde_state() + '; direct-call census of 6 targets; core open 0x57c6530 inlines '
          'open_cf_descriptors_internal (empty CF slice, DirBuilder 0o777) and shares open_raw 0x5828940, '
          'outlive collect 0x5b9ae60 and cf-map collect 0x5c409d0 with the exported copy 0x5828160 (caller 0x5a65489)')


if __name__ == '__main__':
    sys.exit(main())
