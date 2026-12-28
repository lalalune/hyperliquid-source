#!/usr/bin/env python3
'''RE-007 #3916: compare the Result::unwrap Debug vtable of the shared Error at 0x6479d10 with a rebuilt one.

The captured binary is read as data and never run. --build compiles crate/ twice from clean temporary
directories (default and the align8 control) with rustc 1.95.0 and writes ours.json from the objects.
Default mode compares ours.json with #115 and prints the log; --write also writes records.json,
vtable.bin and the data-window shard.
'''
import argparse, glob, hashlib, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
NODE = ROOT / 'artifacts/node/115/hl-node'
SHARD = ROOT / 'research/data-windows/fp-risk-error-vtable.json'
VTABLE, SIZE = 0x6479D10, 32
SLOTS = {0: ('drop', 0x3D57B80), 24: ('fmt', 0x46EF6D0)}
READER = 0x3D4E560
CRATE = 'node115_risk_error_vtable'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def extract(tmp):
    subprocess.run(['ar', 'x', 'release/lib%s.a' % CRATE], cwd=tmp, check=True)
    out = {}
    for path in sorted(glob.glob(tmp + '/%s-*.%s.*.o' % (CRATE, CRATE))):
        e = ELFFile(open(path, 'rb'))
        syms = list(e.get_section_by_name('.symtab').iter_symbols())
        secs = list(e.iter_sections())
        def target(r):
            s = syms[r['r_info_sym']]
            name = s.name or secs[s['st_shndx']].name
            return name, r['r_info_type'], r['r_addend']
        funcs = {}
        for s in syms:
            if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF':
                sec = secs[s['st_shndx']]
                funcs[sec.name] = s.name
                if 'drop_in_place' in s.name and CRATE + '..Error' in s.name:
                    role = 'drop'
                elif CRATE + '..Error$u20$as$u20$core..fmt..Debug' in s.name:
                    role = 'fmt'
                else:
                    continue
                body = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
                rs = e.get_section_by_name('.rela' + sec.name)
                rels = [dict(offset=r['r_offset'], type=r['r_info_type'], target=target(r)[0], addend=r['r_addend'])
                        for r in rs.iter_relocations()] if rs else []
                for r, x in zip(rels, rs.iter_relocations() if rs else []):
                    t = syms[x['r_info_sym']]
                    if t['st_info']['type'] == 'STT_OBJECT' and t['st_shndx'] != 'SHN_UNDEF':
                        r['data'] = secs[t['st_shndx']].data()[t['st_value']:t['st_value'] + t['st_size']].hex()
                out[role] = dict(symbol=s.name, body=body.hex(), relocations=rels)
        for sec in secs:
            if isinstance(sec, RelocationSection) and sec.name.startswith('.rela.data.rel.ro'):
                rs = [(r['r_offset'],) + target(r) for r in sec.iter_relocations()]
                tg = {o: funcs.get(n, n) for o, n, t, a in rs}
                if sorted(tg) == [0, 24] and CRATE + '..Error' in tg[0] and 'Debug' in tg[24]:
                    data = e.get_section_by_name(sec.name[5:]).data()
                    out['vtable'] = dict(section=sec.name[5:], bytes=data.hex(),
                                         relocations=[dict(offset=o, type=t, target=tg[o], addend=a) for o, n, t, a in rs])
    return out


def build():
    res = {}
    for feat in ('default', 'align8'):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp)
            cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked']
            if feat != 'default':
                cmd += ['--features', feat]
            run = subprocess.run(cmd, env=env, cwd=HERE / 'crate', capture_output=True, text=True)
            if run.returncode:
                sys.exit(run.stderr)
            res[feat] = extract(tmp)
    (HERE / 'ours.json').write_text(json.dumps(res, indent=1) + '\n', encoding="utf-8")


class Node:
    def __init__(self):
        self.e = ELFFile(open(NODE, 'rb'))
        self.rel = {}
        for s in self.e.iter_sections():
            if isinstance(s, RelocationSection) and s.name == '.rela.dyn':
                for r in s.iter_relocations():
                    self.rel[r['r_offset']] = (r['r_info_type'], r['r_addend'])
    def read(self, a, n):
        for s in self.e.iter_sections():
            if s['sh_addr'] <= a < s['sh_addr'] + s['sh_size'] and s['sh_type'] != 'SHT_NOBITS':
                return s.data()[a - s['sh_addr']:a - s['sh_addr'] + n]


def rip_fields(body, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = {}
    for i in md.disasm(body, base):
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                out[i.address - base + i.disp_offset] = i.address + i.size + op.mem.disp
        if i.mnemonic in ('call', 'jmp') and i.operands[0].type == capstone.x86.X86_OP_IMM and i.size == 5:
            t = i.operands[0].imm
            if not base <= t < base + len(body):
                out[i.address - base + 1] = t
    return out


def compare(node, ours, log):
    ok = True
    raw = node.read(VTABLE, SIZE)
    words = list(struct.unpack('<4Q', raw))
    nrel = {o: node.rel.get(VTABLE + o) for o in range(0, SIZE, 8) if VTABLE + o in node.rel}
    obytes = bytes.fromhex(ours['vtable']['bytes'])
    owords = list(struct.unpack('<4Q', obytes))
    log.append('node words %s, RELATIVE at %s' % ([hex(w) for w in words], {o: hex(v[1]) for o, v in nrel.items()}))
    log.append('ours words %s, relocations at %s' % ([hex(w) for w in owords], [r['offset'] for r in ours['vtable']['relocations']]))
    eq = raw == obytes and sorted(nrel) == [0, 24] and all(v[0] == 8 for v in nrel.values())
    eq = eq and sorted(r['offset'] for r in ours['vtable']['relocations']) == [0, 24]
    eq = eq and all(r['addend'] == 0 and r['type'] == 1 for r in ours['vtable']['relocations'])
    log.append('vtable bytes and relocation offsets equal: %s' % eq)
    ok &= eq
    for off, (role, addr) in sorted(SLOTS.items()):
        got = nrel.get(off, (None, None))[1]
        slot_ok = got == addr
        body = bytes.fromhex(ours[role]['body'])
        nbody = node.read(addr, len(body))
        mask = set()
        for r in ours[role]['relocations']:
            mask.update(range(r['offset'], r['offset'] + 4))
        nf = rip_fields(nbody, addr)
        fields_ok = sorted(r['offset'] for r in ours[role]['relocations']) == sorted(nf)
        outside = sum(1 for i in range(len(body)) if i not in mask)
        same = sum(1 for i in range(len(body)) if i not in mask and body[i] == nbody[i])
        raw_eq = sum(1 for i in range(len(body)) if body[i] == nbody[i])
        log.append('%s slot +%d -> %s (expected %s): %s; ours %s' % (role, off, hex(got or 0), hex(addr), slot_ok, ours[role]['symbol']))
        log.append('  %d B, %d relocation fields (node rip-relative fields %d, same offsets %s), raw equal %d/%d, outside relocations %d/%d'
                   % (len(body), len(ours[role]['relocations']), len(nf), fields_ok, raw_eq, len(body), same, outside))
        if role == 'fmt':
            for r in ours[role]['relocations']:
                t = nf.get(r['offset'], 0)
                log.append('  +%d %s -> node %s' % (r['offset'], r['target'][:90], hex(t)))
                if 'data' in r:
                    d = bytes.fromhex(r['data'])
                    deq = node.read(t, len(d)) == d
                    log.append('    referenced data %d B %s equal: %s' % (len(d), d.hex(), deq))
                    ok &= deq
                elif 'Display' in r['target']:
                    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                    ins = list(md.disasm(node.read(t, 16), t))[:2]
                    log.append('    node %s: %s' % (hex(t), '; '.join('%s %s' % (i.mnemonic, i.op_str) for i in ins)))
                    if ins[1].mnemonic == 'jmp' and 'rip' in ins[1].op_str:
                        got = ins[1].address + ins[1].size + int(ins[1].op_str.split('rip + ')[1].rstrip(']'), 16)
                        log.append('    tail call through GOT %s -> %s' % (hex(got), hex(node.rel.get(got, (0, 0))[1])))
        ok &= slot_ok and fields_ok and same == outside
    return ok


def write(ours, node):
    vt = bytes.fromhex(ours['vtable']['bytes'])
    (HERE / 'vtable.bin').write_bytes(vt)
    relocs = [dict(offset=o, width=8, kind=8, addend=a) for o, (_, a) in sorted(SLOTS.items())]
    rec = dict(target_sha256=sha(NODE.read_bytes()), issue=3916, vtables=[dict(
        address=hex(VTABLE), trait='Debug', type='Error (shared 112-byte, 16-aligned error enum)',
        node_words=list(struct.unpack('<4Q', node.read(VTABLE, SIZE))), ours_words=list(struct.unpack('<4Q', vt)),
        slots={role: dict(node=hex(addr), ours=ours[role]['symbol'], length=len(bytes.fromhex(ours[role]['body'])),
                          ours_body_sha256=sha(bytes.fromhex(ours[role]['body'])),
                          relocation_offsets=[r['offset'] for r in ours[role]['relocations']])
               for role, addr in SLOTS.values()},
        reader=hex(READER), component='risk', relocations=relocs,
        node_sha256=sha(node.read(VTABLE, SIZE)), ours_sha256=sha(vt))])
    (HERE / 'records.json').write_text(json.dumps(rec, indent=1) + '\n', encoding="utf-8")
    win = dict(id='node115-risk-error-unwrap-debug-6479d10', target='node115', component='risk',
               label='<Error as core::fmt::Debug> vtable of the shared 112-byte error, Result::unwrap in the spot pool helper 0x3d4e560 (0x6479d10)',
               section='.data.rel.ro', address=VTABLE, size=SIZE, target_body_sha256=sha(node.read(VTABLE, SIZE)),
               source=dict(path=REL + '/vtable.bin', encoding='binary', offset=0, length=SIZE, body_sha256=sha(vt)),
               source_kind='rustc 1.95.0 compiled vtable (crate in %s/crate)' % REL,
               boundary_basis='Complete rebuilt vtable: drop_in_place::<Error>, size 112, align 16 and one Debug::fmt slot; both slot bodies equal #115 outside relocation fields',
               evidence=REL + '/records.json',
               relocations=dict(path=REL + '/records.json', pointer=['vtables', 0, 'relocations']))
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=[win]), indent=1) + '\n', encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    if a.build:
        build()
    ours = json.loads((HERE / 'ours.json').read_text(encoding="utf-8"))
    node = Node()
    log = []
    log.append('target %s sha256 %s' % (NODE.relative_to(ROOT), sha(NODE.read_bytes())))
    log.append('== rebuilt (repr(align(16))) ==')
    good = compare(node, ours['default'], log)
    log.append('result: %s' % ('PAIRS' if good else 'NO PAIR'))
    log.append('== control align8 (no repr(align)) ==')
    ctrl = compare(node, ours['align8'], log)
    log.append('result: %s' % ('PAIRS' if ctrl else 'NO PAIR'))
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-fde-component-ownership'))
    sys.path.insert(0, str(ROOT / 'tools'))
    import ownership, byte_progress
    _, _, rows = ownership.graph(4)
    readers = sorted(r[0] for r in rows if VTABLE in r[3])
    code = {}
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            code[int(w['start'])] = (w['id'], 'dependency:' + w['dependency'] if w.get('dependency') else w['component'])
    log.append('readers of %s: %s' % (hex(VTABLE), [(hex(r), code.get(r)) for r in readers]))
    for off, (role, addr) in sorted(SLOTS.items()):
        log.append('slot window %s: %s' % (hex(addr), code.get(addr)))
    good &= readers == [READER] and code.get(READER, (0, 0))[1] == 'risk' and all(a in code for _, a in SLOTS.values())
    log.append('owner risk (only reader is a registered risk window): %s' % good)
    print('\n'.join(log))
    if a.write and good and not ctrl:
        write(ours['default'], node)
    if not good or ctrl:
        sys.exit(1)


if __name__ == '__main__':
    main()
