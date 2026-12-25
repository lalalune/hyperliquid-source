"""RE-002 #3929. Only licensed build scripts run. The node is data."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, CALLER = 0x5c44b40, 0x421e630
ROOT = Path('src')
R = ROOT/'node-runtime/vendor'
N = R/'num-traits-0.2.19'
D = ROOT/'hl-node/vendor/rust_decimal-1.36.0'
A = D.parent/'arrayvec-0.7.9'
PINS = [ROOT/'node115-fees/indexed-credit', R.parent, ROOT/'node115-l1-block-number-precompile']
ITEMS = Path('research/work-items')
TRIPLE = 'x86_64-unknown-linux-gnu'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    return json.loads(p.read_bytes())


def run(*cmd, **kw):
    return subprocess.check_output(cmd, **kw)


def tree(d):
    files = [d/'Cargo.toml', *sorted((d/'src').rglob('*.rs'))]
    if (d/'build.rs').exists():
        files.append(d/'build.rs')
    if d == D:
        files.append(d/'README.md')
    h = hashlib.sha256()
    for f in files:
        h.update(str(f.relative_to(d)).encode() + b'\0' + hashlib.sha256(f.read_bytes()).digest())
    print(d.name, 'inputs', h.hexdigest(), end=' ')
    if (d/'.cargo-checksum.json').exists():
        rec = read(d/'.cargo-checksum.json')
        for name, digest in rec['files'].items():
            check(sha((d/name).read_bytes()) == digest, name)
        print('package', rec['package'], 'vcs', read(d/'.cargo_vcs_info.json')['git']['sha1'])
    else:
        print('vcs', read(d/'.cargo_vcs_info.json')['git']['sha1'])


def provenance(node, elf):
    inv = read(ITEMS/'RE-002-node115-vendor-inventory/inventory.json')
    prov = read(ITEMS/'RE-002-build-provenance/provenance-115.json')
    check(inv['target']['sha256'] == prov['sha256'] == SHA, 'target')
    vendor, = [x for x in inv['vendored'] if x['directory'] == 'rust_decimal']
    paths = sorted(set(m.decode() for m in re.findall(rb'z_vendor/rust_decimal/(src/[a-z_/]+\.rs)', node)))
    check(paths == sorted(vendor['source_files']) and vendor['version_in_path'] is None, 'paths')
    dirs = [x['value']['dir'] for x in prov['facts'] if x['key'] == 'crate.z_vendor_dir']
    check('rust_decimal' in dirs and not any(n in dirs or n.encode() in node or
          n in str(inv['vendored'] + inv['forks']) for n in ('autocfg', 'num-traits')), 'path inventory')
    check(('rustc version ' + inv['rustc']).encode() in elf.get_section_by_name('.comment').data(), 'rustc')
    print('node115', SHA, inv['rustc'], 'rust_decimal paths', len(paths), 'autocfg/num-traits absent')
    for d in [N, D, A]:
        tree(d)
    for i, d in enumerate(PINS):
        ac = d/f'vendor/autocfg-1.5.{i}'
        tree(ac)
        lock = tomllib.loads((d/'Cargo.lock').read_text())['package']
        pkg = {x['name']: x for x in lock}
        check(pkg['autocfg']['version'] == f'1.5.{i}' and pkg['num-traits']['version'] == '0.2.19'
              and 'autocfg' in pkg['num-traits']['dependencies'], 'lock')
        patch = tomllib.loads((d/'Cargo.toml').read_text())['patch']['crates-io']
        for name, path in [('num-traits', N), ('autocfg', ac)]:
            check((d/patch[name]['path']).samefile(path), 'path patch')
    for i, users in [(0, ['chrono']), (2, [])]:
        result = run('cargo', '+1.95.0', 'tree', '--locked', '--offline', '--manifest-path',
                     PINS[i]/'Cargo.toml', '-i', 'autocfg', '--prefix', 'none', '--format', '{p}',
                     stderr=subprocess.PIPE).decode().splitlines()
        names = [s.split()[0] for s in result]
        check((names[:3] == ['autocfg', 'num-traits', *users]) if users else not names, 'tree')
        print(PINS[i].name, 'active reverse tree', names)
    meta = json.loads(run('cargo', '+1.95.0', 'metadata', '--format-version', '1', '--offline',
                          '--locked', '--manifest-path', 'src/hl-node/Cargo.toml', '--filter-platform', TRIPLE))
    nodes = {n['id']: n for n in meta['resolve']['nodes']}
    graph = {p['name']: nodes[p['id']] for p in meta['packages'] if p['id'] in nodes}
    for name, path, features in [('autocfg', R/'autocfg-1.5.1', []), ('num-traits', N, ['i128', 'std']),
                                 ('rust_decimal', D, []), ('arrayvec', A, []), ('rmp', R/'rmp-0.8.15', ['default','std'])]:
        n = graph[name]
        check(str(path.resolve()) in n['id'] and n['features'] == features, name)
        print('hl-node', path.name, features)
    for parent, child, kind in [('rmp', 'num-traits', None), ('num-traits', 'autocfg', 'build'),
                                ('action-dispatch', 'rust_decimal', None), ('rust_decimal', 'num-traits', None)]:
        edge, = [x for x in graph[parent]['deps'] if x['pkg'] == graph[child]['id']]
        check(any(k['kind'] == kind for k in edge['dep_kinds']), parent)
    check('num-traits/std' in tomllib.loads((R/'rmp-0.8.15/Cargo.toml').read_text())['features']['std'], 'std edge')


def relas(obj, idx):
    sec, = [s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx]
    syms = obj.get_section(sec['sh_link'])
    return [(r['r_offset'], r['r_info_type'], syms.get_symbol(r['r_info_sym']), r['r_addend'])
            for r in sec.iter_relocations()]


def build(out):
    rust = run('rustup', 'which', '--toolchain', '1.95.0', 'rustc').decode().strip()
    version = run(rust, '-Vv').decode()
    check('59807616e' in version and 'host: ' + TRIPLE in version, 'compiler')
    env = dict(os.environ, OUT_DIR=str(out), RUSTC=rust, HOST=TRIPLE, TARGET=TRIPLE)
    def compile_rs(src, edition, *args):
        run(rust, '--cap-lints=allow', '--edition='+edition, src, *args, env=env)

    def lib(d, name, edition, *args):
        compile_rs(d/'src/lib.rs', edition, '--crate-name', name, '--crate-type=rlib', '-O',
                   '-Coverflow-checks=yes', '-Ccodegen-units=16', '--out-dir', out, *args)

    compile_rs(D/'build.rs', '2021', '-o', out/'docs')
    run(out/'docs', cwd=D, env=env)
    probes = {}
    # Real build outputs followed by single-factor and combined feature controls.
    for pin, probe, std, dec in [(1,1,1,0), (0,1,1,0), (2,1,1,0), (1,0,1,0),
                                 (1,1,0,0), (1,1,0,1), (1,1,1,1)]:
        if pin not in probes:
            lib(PINS[pin]/f'vendor/autocfg-1.5.{pin}', 'autocfg', '2015')
            compile_rs(N/'build.rs', '2021', '--extern', f'autocfg={out}/libautocfg.rlib', '-o', out/'probe')
            lines = run(out/'probe', cwd=N, env=env).decode().splitlines()
            flags = [x.split('=', 1)[1] for x in lines if x.startswith('cargo:rustc-cfg=')]
            check(flags == ['has_total_cmp'], 'probe')
            print('autocfg 1.5.'+str(pin), lines)
            probes[pin] = flags
        stdflag = ['--cfg', 'feature="std"']
        lib(A, 'arrayvec', '2018', *(stdflag if dec else []))
        lib(N, 'num_traits', '2021', '--cfg', 'feature="i128"', *(stdflag if std else []),
            *(['--cfg', probes[pin][0]] if probe else []))
        lib(D, 'rust_decimal', '2021', '--extern', f'num_traits={out}/libnum_traits.rlib',
            '--extern', f'arrayvec={out}/libarrayvec.rlib', *(stdflag if dec else []))
        archive = out/'librust_decimal.rlib'
        found = []
        for member in run('ar', 't', archive).decode().splitlines():
            if not member.endswith('.o'):
                continue
            obj = ELFFile(io.BytesIO(run('ar', 'p', archive, member)))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if 'ToPrimitive$GT$6to_f64' in sym.name and sym['st_info']['type'] == 'STT_FUNC':
                    idx = sym['st_shndx']
                    raw = obj.get_section(idx).data()
                    check(sym['st_size'] == len(raw) and not sym['st_value'], 'symbol extent')
                    found.append((obj, raw, relas(obj, idx)))
        result, = found
        print('pin probe num_std decimal_std', pin, probe, std, dec, len(result[1]), sha(result[1]))
        yield bool(std or dec), result


def verify():
    node = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(node) == SHA, 'ELF digest')
    elf = ELFFile(io.BytesIO(node))
    provenance(node, elf)
    text, ro, got, frame, dyn = [elf.get_section_by_name(s) for s in
                                ('.text', '.rodata', '.got', '.eh_frame', '.rela.dyn')]
    base, code = text['sh_addr'], text.data()
    rb, data = ro['sh_addr'], ro.data()
    rel = {a: b for a, t, b in struct.iter_unpack('<QQq', dyn.data()) if t == 8}
    catalogue = read(Path('research/catalogue/byte-coverage.json'))['windows']
    rows = {r['start']: r for r in catalogue}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def body(addr):
        r = rows[addr]
        buf = code[addr-base:r['end']-base]
        check(sha(buf) == r['target_body_sha256'], 'catalogue '+hex(addr))
        return buf

    def slot(dest):
        a, = [a for a, b in rel.items() if b == dest and got['sh_addr'] <= a < got['sh_addr']+got['sh_size']]
        return a

    def rip(i):
        mem = i.operands[-1].mem
        check(i.operands[-1].type == cs.x86.X86_OP_MEM and mem.base == cs.x86.X86_REG_RIP, 'rip')
        return i.address + i.size + mem.disp

    def cfg(start):
        raw = body(start)
        with open('work/index/node-115-fde.tsv') as f:
            row, = [l.split() for l in f if l.startswith(hex(start)+'\t')]
        fde = int(row[4], 16)
        pos = fde-frame['sh_addr']
        buf = frame.data()
        size, back, delta, span = struct.unpack_from('<IIiI', buf, pos)
        check(size >= 12 and fde+4-back == int(row[5], 16) and buf[pos+8-back:pos+12-back] == bytes(4)
              and fde+8+delta == start and span == len(raw) == int(row[2])
              and start+span == int(row[1], 16), 'FDE')
        ins = {i.address:i for i in md.disasm(raw, start)}
        pending, seen = [start], {}
        while pending:
            pc = pending.pop()
            if pc in seen or pc == start+span:
                continue
            i = seen[pc] = ins[pc]
            if i.group(cs.CS_GRP_JUMP):
                check(i.operands[0].type == cs.x86.X86_OP_IMM, 'branch')
                pending.append(i.operands[0].imm)
            if i.mnemonic not in ('jmp', 'ret', 'ud2'):
                pending.append(pc+i.size)
        print(rows[start]['id'], 'FDE', hex(fde), hex(start), span, sha(raw), 'reachable instructions', len(seen))
        return seen

    caller = cfg(CALLER)
    ins = cfg(VA)
    for pc, dest in [(0x421e650, 0x43099f0), (0x421e692, VA)]:
        check(caller[pc].mnemonic == 'call' and rip(caller[pc]) == slot(dest), 'caller edge')
        print('call', hex(pc), 'RELATIVE', hex(slot(dest)), '->', hex(dest))
    shard = read(Path('research/byte-windows/dep-vendored-crates-01.json'))
    entry, = [r for r in shard['windows'] if r['id'] == rows[VA]['id']]
    src = entry['source']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        fixture = f.read(entry['end']-VA)
    target = body(VA)
    check(sha(fixture) == src['body_sha256'] and sha(target) == entry['target_body_sha256'], 'registry')
    diff = [j for j,(x,y) in enumerate(zip(fixture, target)) if x != y]
    check(len(diff) == 32 and len(target)-len(diff) == rows[VA]['raw_equal_bytes'], 'raw')
    print('source', sha(fixture), 'raw difference offsets', diff)

    helpers = {'__floattidf':0x63f0160, '__floatuntidf':0x63f00d0, '__udivti3':0x63efec0,
               '__powidf2':0x63f0080, 'round':0x63efe40, 'panic_const_mul_overflow':0x1681dc0}
    for name, a in helpers.items():
        check((name if name != '__floatuntidf' else 'unsigned128 to binary64') in rows[a]['label'], name)
        print(name, hex(slot(a)), 'RELATIVE', hex(a), sha(body(a)))
    literals = {}
    for a, op, value in [(0x5f7e420, 'mulsd', struct.pack('<d', 10.0)),
                         (helpers['round'], 'movapd', struct.pack('<QQ', 1<<63, 1<<63))]:
        hits = set()
        for i in md.disasm(body(a), a):
            if i.mnemonic == op and i.operands[-1].type == cs.x86.X86_OP_MEM and i.operands[-1].mem.base == cs.x86.X86_REG_RIP:
                p = rip(i)
                if p >= rb and data[p-rb:p-rb+len(value)] == value:
                    hits.add(p)
        literals[value], = hits
        print('peer', hex(a), op, value.hex(), hex(literals[value]))

    def describe(obj, refs):
        fields = []
        for off, kind, sym, add in refs:
            check(add == -4 and kind in (2,9), 'RELA')
            if kind == 9:
                label = sym.name
                if label.endswith('panic_const_mul_overflow'):
                    label = 'panic_const_mul_overflow'
            else:
                idx = sym['st_shndx']
                section = obj.get_section(idx)
                p = sym['st_value']
                if section.name.startswith('.data.rel.ro'):
                    (o, k, file, bias), = relas(obj, idx)
                    check((o,k,p) == (0,1,0), 'location RELA')
                    n, line, col = struct.unpack_from('<QII', section.data(), 8)
                    start = file['st_value']+bias
                    path = obj.get_section(file['st_shndx']).data()[start:start+n]
                    check(path.endswith(b'/library/core/src/num/mod.rs'), 'source path')
                    label = ('core/src/num/mod.rs', line, col)
                else:
                    width = section['sh_entsize']
                    check(width in (8,16), 'literal')
                    label = section.data()[p:p+width].hex()
            fields.append((off, kind, label, add))
        return fields

    with tempfile.TemporaryDirectory(dir='work') as tmp:
        common = None
        for match, (obj, raw, refs) in build(Path(tmp).resolve()):
            fields = describe(obj, refs)
            if not match:
                labels = {f[2] for f in fields}
                check(len(raw) == 838 and 'fmod' in labels and not labels.intersection(['round','__powidf2']), 'fallback')
                print('fallback', raw.hex(), fields)
                continue
            check(raw == fixture and len(fields) == 10, 'object')
            if common is None:
                print('matching object', raw.hex())
                common = fields
            check(fields == common, 'relocation identity')

    def predict(field):
        off, kind, label, add = field
        if kind == 9:
            return slot(helpers[label])
        if isinstance(label, str):
            return literals[bytes.fromhex(label)]
        path, line, col = label
        name = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/' + path.encode()
        tail = struct.pack('<QII', len(name), line, col)
        desc = elf.get_section_by_name('.data.rel.ro')
        db, dd = desc['sh_addr'], desc.data()
        addr, = [a for a,b in rel.items() if db <= a < db+len(dd)-23 and dd[a-db+8:a-db+24] == tail
                 and rb <= b and data[b-rb:b-rb+len(name)] == name]
        return addr

    predicted = {}
    for field in common:
        off, kind, label, add = field
        dest = predict(field)
        # Capstone reports disp_size=2 for 66 0f 57 05 disp32. Check the
        # relocation width against the decoded start and instruction end.
        i, = [i for i in ins.values() if i.address+i.disp_offset == VA+off
              and i.address+i.size == VA+off+4]
        check(rip(i) == dest and fixture[off:off+4] == bytes(4), 'destination')
        predicted[off] = dest+add-VA-off
        print(hex(i.address), i.mnemonic, off, 'GOTPCREL' if kind == 9 else 'PC32', label, add, hex(dest))

    def compare(buf):
        cursor = 0
        for off, value in sorted(predicted.items()):
            check(buf[cursor:off] == fixture[cursor:off], 'instruction')
            check(struct.unpack_from('<i', buf, off)[0] == value, 'displacement')
            cursor = off+4
        check(buf[cursor:] == fixture[cursor:], 'tail')

    compare(target)
    for off, reason in [(0, 'instruction'), (603, 'displacement')]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            compare(bad)
        except ValueError as e:
            check(str(e) == reason, 'wrong control')
            print('rejected bit flip', off, reason)
        else:
            raise ValueError('accepted corrupt body')
    print('PASS 637/669 raw, 629/629 outside fields, 10/10 predicted, 0 residual')


if __name__ == '__main__':
    verify()
