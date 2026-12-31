"""RE-008 #3928: byte-identity attempt on the #115 retired-signer writer 0x3c36ba0 (negative result).

Static part: re-derive the target facts from the pinned node bytes. Build part: rebuild every
variant in variants.json from probe.rs and src/node115-base/src/l1_map.rs with rustc 1.95.0 ThinLTO,
measure each object against the target and require the recorded measurements and that none matches.
Usage: verify.py [--static] [--write]
"""
import difflib
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records  # noqa: E402

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = Path('src/node115-base/src/l1_map.rs')
BASE_SHA = '92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2'
LOCK = Path('research/work-items/RE-001-i3928-core-logic-wave2/jailing_harness/Cargo.toml')
VA, END = 0x3c36ba0, 0x3c374dd
FLAGS = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=cdylib', '-Copt-level=3',
         '-Coverflow-checks=yes', '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps']
DIRECT = [0x370bed0, 0x3db04c0, 0x3904f30, 0x455a9e0, 0x3883600, 0x4548f00, 0x3904f30, 0x370d5e0,
          0x63f0a50, 0x63f0a50]
GOT = [0x64df9f0, 0x64df4a0, 0x64df770]

# Source edits. Each is (old, new) applied once, or ('*', old, new) applied to every occurrence.
INS = ('    pub fn insert(&mut self, key: K, value: V) -> Option<V> {',
       '    #[inline]\n    pub fn insert(&mut self, key: K, value: V) -> Option<V> {')
ENT = ("    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {",
       "    #[inline]\n    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {")
OCC = [('    pub fn insert(&mut self, value: V) -> V {', '    #[inline]\n    pub fn insert(&mut self, value: V) -> V {'),
       ('    pub fn get_mut(&mut self) -> &mut V {', '    #[inline]\n    pub fn get_mut(&mut self) -> &mut V {')]
TO_INLINE = ('*', '#[inline(always)]', '#[inline]')
DROP_ALWAYS = ('*', '#[inline(always)]', '')
SLOT = [('Self::Small { map, idx } => &mut map.get_mut(*idx).expect("Out of bounds access").1,',
         'Self::Small { map, idx } => slot_mut(map, *idx),'),
        ('Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,',
         'Self::Small { map, idx } => slot_mut(map, idx),'),
        ('*', 'impl<K: Ord, V> L1Map<K, V> {\n    /// Build from unordered rows',
         '#[inline(always)]\nfn slot_mut<K, V>(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {\n'
         '    &mut map.get_mut(idx).expect("Out of bounds access").1\n}\n\n'
         'impl<K: Ord, V> L1Map<K, V> {\n    /// Build from unordered rows')]
GM = [("""    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.into_mut(),
        }
    }""", """    pub fn into_mut(mut self) -> &'a mut V {
        let value: *mut V = self.get_mut();
        unsafe { &mut *value }
    }""")]
BASES = {
    'repo': [], 'i': [INS], 'ie': [INS, ENT], 'iea': [INS, ENT, *OCC],
    'ie-inline': [INS, ENT, TO_INLINE], 'ie-noattr': [INS, ENT, DROP_ALWAYS],
    'ie-slot': [INS, ENT, *SLOT], 'ie-slot-noattr': [INS, ENT, *SLOT, DROP_ALWAYS],
    'ie-noattr-getmut': [INS, ENT, DROP_ALWAYS, *GM],
}

CALL = 'state.owners.insert(*signer, (last, *validator));'
SIG = 'pub fn retire_signer(state: &mut Staking, validator: &Address, signer: &Address) {'
P0 = [('fn last_key(m: &L1Map<u64, [u64; 9]>) -> Option<&u64> {', 'fn last_key(m: &L1Map<u64, [u64; 9]>) -> Option<u64> {'),
      ('rows.back().map(|(k, _)| k),', 'rows.back().map(|(k, _)| *k),'),
      ('tree.last_key_value().map(|(k, _)| k),', 'tree.last_key_value().map(|(k, _)| *k),'),
      ('last_key(&state.history).copied().unwrap_or(0)', 'last_key(&state.history).unwrap_or(0)')]
OWNER = [('owners: L1Map<Address, (u64, Address)>,', 'owners: L1Map<Address, Owner>,'),
         ('#[repr(C)]\npub struct Staking', 'pub struct Owner { pub validator: Address, pub height: u64 }\n\n#[repr(C)]\npub struct Staking'),
         (CALL, 'state.owners.insert(*signer, Owner { validator: *validator, height: last });')]
PROBES = {
    'p0-copy-in-arm': P0,
    'p1': [],
    'va-by-value': [(SIG, 'pub fn retire_signer(state: &mut Staking, validator: Address, signer: Address) {'),
                    ('state.retired.insert(*signer);', 'state.retired.insert(signer);'),
                    (CALL, 'state.owners.insert(signer, (last, validator));')],
    'vb-copy-after-set': [(CALL, 'let v = *validator;\n    state.owners.insert(*signer, (last, v));')],
    'vc-copy-before-set': [('    state.retired.insert(*signer);\n', '    let v = *validator;\n    state.retired.insert(*signer);\n'),
                           (CALL, 'state.owners.insert(*signer, (last, v));')],
    'vd-validator-by-value': [(SIG, 'pub fn retire_signer(state: &mut Staking, validator: Address, signer: &Address) {'),
                              (CALL, 'state.owners.insert(*signer, (last, validator));')],
    've-contains-first': [('    state.retired.insert(*signer);\n', '    if !state.retired.contains(signer) { state.retired.insert(*signer); }\n')],
    'm-entry-into-mut': [(CALL, 'match state.owners.entry(*signer) { base::Entry::Occupied(e) => { *e.into_mut() = (last, *validator); } '
                                'base::Entry::Vacant(e) => { e.insert((last, *validator)); } }')],
    'e-entry-insert': [(CALL, 'match state.owners.entry(*signer) { base::Entry::Occupied(mut e) => { e.insert((last, *validator)); } '
                              'base::Entry::Vacant(e) => { e.insert((last, *validator)); } }')],
    'o-or-insert': [(CALL, '*state.owners.entry(*signer).or_insert((last, *validator)) = (last, *validator);')],
    's-owner-struct': OWNER,
    's2-owner-struct-height-first': [*OWNER[:1],
        ('#[repr(C)]\npub struct Staking', 'pub struct Owner { pub height: u64, pub validator: Address }\n\n#[repr(C)]\npub struct Staking'),
        (CALL, 'state.owners.insert(*signer, Owner { height: last, validator: *validator });')],
}
# (name, base, probe, extra rustc flags). Tests in probe.rs are cfg(test) and not built here.
VARIANTS = [
    ('a0', 'repo', 'p0-copy-in-arm', []), ('a1', 'repo', 'p1', []),
    ('b1', 'i', 'p1', []), ('b2', 'ie', 'p0-copy-in-arm', []), ('b3', 'ie', 'p1', []), ('b4', 'iea', 'p1', []),
    ('b5', 'ie', 'm-entry-into-mut', []), ('b6', 'ie', 'e-entry-insert', []), ('b7', 'ie', 'o-or-insert', []),
    ('b8', 'ie', 've-contains-first', []), ('b9', 'ie-slot', 'p1', []),
    ('c1', 'ie-inline', 'p1', []), ('c2', 'ie-noattr', 'p1', []), ('c3', 'ie-slot-noattr', 'p1', []),
    ('c4', 'ie-noattr-getmut', 'p1', []),
    ('d1', 'ie-slot-noattr', 'va-by-value', []), ('d2', 'ie-slot-noattr', 'vb-copy-after-set', []),
    ('d3', 'ie-slot-noattr', 'vc-copy-before-set', []), ('d4', 'ie-slot-noattr', 'vd-validator-by-value', []),
    ('d5', 'ie-slot-noattr', 'm-entry-into-mut', []), ('d6', 'ie-slot-noattr', 's-owner-struct', []),
    ('d7', 'ie-slot-noattr', 's2-owner-struct-height-first', []),
    ('e1', 'ie-slot-noattr', 'p1', ['-Ccodegen-units=8']), ('e2', 'ie-slot-noattr', 'p1', ['-Ccodegen-units=256']),
    ('e3', 'ie-slot-noattr', 'p1', ['-Ccodegen-units=1']), ('e4', 'repo', 'p1', ['-Ccodegen-units=1']),
]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def edit(text, edits):
    for e in edits:
        if e[0] == '*':
            check(e[1] in text, 'edit anchor: ' + e[1][:50])
            text = text.replace(e[1], e[2])
        else:
            check(text.count(e[0]) == 1, 'edit anchor: ' + e[0][:50])
            text = text.replace(e[0], e[1])
    return text


def disasm(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    return list(md.disasm(code, base))


def norm(insns):
    out = []
    for i in insns:
        op = 'T' if i.mnemonic.startswith('j') or i.mnemonic == 'call' else i.op_str
        out.append(i.mnemonic + ' ' + re.sub(r'rip( [-+] 0x[0-9a-f]+)?', 'rip+R', op))
    return out


def target(binary, pinned=True):
    check(not pinned or sha(binary) == NODE, 'node digest')
    frames = {f['start']: f for f in eh_frame_records(binary)[1]}
    check(frames[VA]['end'] == END, 'FDE extent')
    elf = ELFFile(io.BytesIO(binary))
    text = elf.get_section_by_name('.text')
    off = text['sh_offset'] + VA - text['sh_addr']
    body = binary[off:off + END - VA]
    ins = disasm(body, VA)
    check(sum(i.size for i in ins) == len(body) == 2365 and len(ins) == 460, 'decode')
    check(ins[6].mnemonic == 'sub' and ins[6].op_str == 'rsp, 0xf8', 'frame')
    direct = [int(i.op_str, 16) for i in ins if i.mnemonic == 'call' and i.op_str.startswith('0x')]
    check(direct == DIRECT, 'direct calls')
    got = [i.address + i.size + int(m.group(1), 16) for i in ins if i.mnemonic == 'call'
           for m in [re.match(r'qword ptr \[rip \+ (0x[0-9a-f]+)\]', i.op_str)] if m]
    check(got == GOT, 'GOT calls')
    check(sum(i.mnemonic == 'call' and i.op_str == 'rbp' for i in ins) == 2, 'memcmp calls')
    # one expect site: "Out of bounds access" (20 B) with Location 0x647dc88
    k = [n for n, i in enumerate(ins) if i.mnemonic == 'call' and 'rip' in i.op_str][-1]
    lea = lambda i: i.address + i.size + int(re.search(r'rip ([-+] 0x[0-9a-f]+)', i.op_str).group(1).replace(' ', ''), 16)
    check(lea(ins[k - 3]) == 0x7c624d and lea(ins[k - 2]) == 0x647dc88 and ins[k - 1].op_str == 'esi, 0x14', 'panic site')
    ro = elf.get_section_by_name('.rodata')
    s = ro['sh_offset'] + 0x7c624d - ro['sh_addr']
    check(binary[s:s + 20] == b'Out of bounds access', 'panic string')
    ops = ' '.join(i.op_str for i in ins)
    for field in ('rdi + 0x48', 'r14 + 0x50', 'r14 + 0x180', 'r14 + 0x1e8', 'r14 + 0x200', 'r12 + 0xe6', 'r15 + 0x246'):
        check(field in ops, 'field ' + field)
    return body, ins


def obj_function(directory):
    for path in sorted(directory.glob('lib.probe.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        syms = elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym.name == 'retire_signer' and sym['st_size']:
                sec = elf.get_section(sym['st_shndx'])
                rel = elf.get_section_by_name('.rela' + sec.name)
                fields = []
                for r in rel.iter_relocations() if rel else []:
                    c = syms.get_symbol(r['r_info_sym'])
                    fields.append((r['r_offset'], r['r_info_type'], c.name or elf.get_section(c['st_shndx']).name))
                return sec.data()[sym['st_value']:sym['st_value'] + sym['st_size']], fields
    raise ValueError('retire_signer not found')


def build(root, name, base_text, probe_text, extra):
    d = root / name
    d.mkdir()
    (d / 'base.rs').write_text(base_text)
    (d / 'probe.rs').write_text(probe_text)
    deps = Path('work/jem6/release/deps').resolve()
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    subprocess.run(FLAGS + extra + ['-L', 'dependency=' + str(deps), '--extern', 'tikv_jemallocator=' + str(jem),
                                    'probe.rs', '-o', 'lib.so'], cwd=d, check=True, capture_output=True)
    return obj_function(d)


def measure(raw, fields, body, tins):
    oins = disasm(raw, 0)
    check(sum(i.size for i in oins) == len(raw), 'object decode')
    frame = next(i.op_str for i in oins[:10] if i.mnemonic == 'sub' and i.op_str.startswith('rsp'))
    mask = {i for off, _, _ in fields for i in range(off, off + 4)}
    n = min(len(raw), len(body))
    sm = difflib.SequenceMatcher(None, norm(oins), norm(tins), autojunk=False)
    return dict(object_length=len(raw), object_sha256=sha(raw), frame=frame.split(', ')[1],
                instructions=len(oins), matching_instructions=sum(b.size for b in sm.get_matching_blocks()),
                expect_sites=sum('expect_failed' in f[2] for f in fields), relocations=len(fields),
                raw_equal=sum(raw[i] == body[i] for i in range(n)),
                equal_or_relocation=sum(raw[i] == body[i] or i in mask for i in range(n)),
                match=len(raw) == len(body) and all(raw[i] == body[i] or i in mask for i in range(n)))


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    body, tins = target(binary)
    base = BASE.read_text()
    check(sha(base.encode()) == BASE_SHA, 'l1_map.rs digest')
    probe = (HERE / 'probe.rs').read_text()
    if sys.argv[1:] != ['--write']:
        record = json.loads((HERE / 'variants.json').read_text())
        check(record['probe_sha256'] == sha(probe.encode()) and record['base_sha256'] == BASE_SHA, 'pinned inputs')
        check(record['target_sha256'] == sha(body), 'target body')
    # Controls: a one-byte change to the frame size or to the panic Location must be rejected.
    for at in (VA + 0xd, 0x3c3747e):
        bad = bytearray(binary)
        bad[ELFFile(io.BytesIO(binary)).get_section_by_name('.text')['sh_offset'] + at
            - ELFFile(io.BytesIO(binary)).get_section_by_name('.text')['sh_addr']] ^= 1
        try:
            target(bytes(bad), pinned=False)
        except ValueError:
            continue
        raise ValueError('corrupted target accepted')
    print('static OK', NODE, hex(VA), hex(END), len(body), 'B', len(tins), 'instructions, frame 0xf8, one expect site')
    if sys.argv[1:] == ['--static']:
        return
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 '), 'compiler')
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--manifest-path', LOCK, '--target-dir',
                    Path('work/jem6').resolve(), '-p', 'tikv-jemallocator', '--release', '-j4'],
                   check=True, capture_output=True)
    rows = []
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        for name, b, p, extra in VARIANTS:
            raw, fields = build(root, name, edit(base, BASES[b]), edit(probe, PROBES[p]), extra)
            row = dict(name=name, base=b, probe=p, flags=extra, **measure(raw, fields, body, tins))
            rows.append(row)
            print(name, b, p, ' '.join(extra), row['object_length'], row['frame'], row['expect_sites'],
                  f"{row['matching_instructions']}/{len(tins)}", row['equal_or_relocation'])
        again, _ = build(root, 'again', edit(base, BASES['ie-slot-noattr']), probe, [])
        check(sha(again) == next(r['object_sha256'] for r in rows if r['name'] == 'c3'), 'two builds')
        tests = root / 'tests'
        tests.mkdir()
        (tests / 'base.rs').write_text(base)
        (tests / 'probe.rs').write_text(probe)
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', 'probe.rs', '-o', 't'], cwd=tests,
                       check=True, capture_output=True)
        out = subprocess.run(['./t', '--test-threads=1'], cwd=tests, check=True, capture_output=True, text=True).stdout
        check('test tests::layout ... ok' in out and 'test tests::writes_last_history_key_and_owner ... ok' in out
              and '; 0 failed;' in out, 'probe tests')
    check(not any(r['match'] for r in rows), 'a variant matches: register it instead')
    result = dict(node=NODE, rustc=version, flags=FLAGS, base_sha256=BASE_SHA, probe_sha256=sha(probe.encode()),
                  target_sha256=sha(body), target_instructions=len(tins), variants=rows)
    data = json.dumps(result, indent=1, sort_keys=True) + '\n'
    if sys.argv[1:] == ['--write']:
        (HERE / 'variants.json').write_text(data)
    check((HERE / 'variants.json').read_text() == data, 'variants changed')
    best = max(rows, key=lambda r: r['matching_instructions'])
    print('PASS', len(rows), 'variants built, 0 match; best', best['name'], best['object_length'], 'B',
          f"{best['matching_instructions']}/{len(tins)} instructions", 'two builds equal, probe tests 2/2')


if __name__ == '__main__':
    main()
