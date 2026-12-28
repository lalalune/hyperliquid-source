#!/usr/bin/env python3
"""MIT. RE-005 #3907. Build and run only the independent Rust greeting probe."""
import argparse
from collections import Counter
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit("Checks require asserts. Run without -O.")
sys.dont_write_bytecode = True
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
import cases

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3907-step2-b'
H = HERE.parent / 'RE-005-node115-serialization-vec-writer-twins/harness'
BASE = '847db11145576bce72a6d590773ac9ff9b2f2e98'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OLD = '0feff8cf52bf8618ac1a265ab93a7211dc7ea844304db336cd7d117623cc8401'
FLAGS = '--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1'
LIB = '--crate-name=size_model --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=1 lib.rs'
APP = ('--crate-name=app -Clink-arg=-Wl,--threads=1 -Csave-temps -Clto=thin -Ccodegen-units=8 '
       '--extern size_model=libsize_model.rlib --out-dir . app.rs')
LINK = '-flavor gnu --threads=1 --gc-sections --no-relax --eh-frame-hdr'
LAYOUT = {
    'outer': (0x2cd6de0, 1305, '5Enum6'),
    'fixed': (0x2a01300, 597, '11ThreeChunks'),
    'scalar': (0x2935e30, 680, '18varint_u64_ordered'),
    'tag': (0x2935c50, 476, '18varint_u32_ordered'),
    'array': (0x2788120, 120, 'Ahj20_'),
    'reserve': (0x231e050, 142, 'do_reserve_and_handle'),
    'switch': (0x60be64, 24, '5Enum6'),
}
OUTSIDE = {
    'maps': (0x2702610, 278, '11TwoNiches32'), 'list': (0x232d9e0, 251, '6VecSig'),
    'finish': (0x231dc90, 233, '11finish_grow'), 'error': (0x141e264, 21, '12handle_error'),
}
VA = {k: v[0] for k, v in (LAYOUT | OUTSIDE).items()} | {'memcpy': 0x64df508, 'failure': 0x64df498}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    assert sha(data) == digest, path.name
    return data.decode()


def run(cwd, args):
    # Paths in compiler arguments are relative and the working directory is fresh.
    return subprocess.check_output(args, cwd=cwd, env={**os.environ, 'TMPDIR': str(cwd)})


def compile_probe(d, stub):
    lib = pinned(H/'lib_enum_order.rs', '8085797d13ee6c97cd11ac4cdd161b2d7b24a6a0b617171e8ebb968c36bc8739')
    app = pinned(H/'enum_order.rs', '1d2d69cd169bc9b29b1f1d49e5d2f049c4eb5c192f3154d4622e8d31744669f7')
    if not stub:
        lib = lib[:lib.index('#[inline(never)]')] + (HERE/'ordered.rs').read_text(encoding="utf-8") + lib[lib.index('impl Encode for u32'):]
    lib += ('\n#[inline(never)] pub fn extra(x: &mut Vec<()>, y: &mut Vec<[u8; 2048]>, n: usize) '
            '{ x.reserve(n); y.reserve(n); }\n')
    start = app.index('    #[repr(C)]\n    pub struct ThreeChunks')
    app = app[:start] + (HERE/'fixed.rs').read_text(encoding="utf-8") + app[app.index('    pub enum L1Map'):]
    app = app.replace('fn main() {', 'mod samples; fn main() { samples::run(); black_box(extra as *const ());')
    files = {'lib.rs': lib, 'app.rs': app, 'samples.rs': (HERE/'samples.rs').read_text(encoding="utf-8")}
    for name, src in files.items():
        (d/name).write_text(src, encoding="utf-8")
    for args in (LIB, APP):
        run(d, ['rustc', '+1.95.0', *FLAGS.split(), *args.split()])
    return {k: sha(v.encode()) for k, v in files.items()}


def read_elf(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def objects(d):
    # Only the consumer CGUs and our size_model rlib, never a sysroot lookalike.
    result = {}
    for path in sorted([*d.glob('app.app.*.rcgu.o'), *d.glob('app.size_model.*.rcgu.o')]):
        f = read_elf(path)
        syms = f.get_section_by_name('.symtab')
        for key, (_, _, part) in LAYOUT.items():
            if (key == 'reserve') != path.name.startswith('app.size_model.'):
                continue
            prefix = '.rodata.' if key == 'switch' else '.text.'
            for sec in f.iter_sections():
                if not sec.name.startswith(prefix) or part not in sec.name:
                    continue
                assert key not in result
                if key != 'switch':
                    sym, = syms.get_symbol_by_name(sec.name.split('.', 2)[-1].removeprefix('unlikely.'))
                    assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
                    assert sym['st_size'] == sec.data_size and f.get_section(sym['st_shndx']).name == sec.name
                fields = []
                for r in f.get_section_by_name('.rela'+sec.name).iter_relocations():
                    ref = syms.get_symbol(r['r_info_sym'])
                    name = ref.name or f.get_section(ref['st_shndx']).name
                    fields.append([r['r_offset'], r['r_info_type'], r['r_addend'], name])
                result[key] = dict(obj=path.name, obj_sha=sha(path.read_bytes()), section=sec.name,
                                   raw=sec.data().hex(), rela=fields)
    assert result.keys() == LAYOUT.keys()
    return result


def bindings(parts):
    names = {}
    for key, part in parts.items():
        section = part['section']
        name = section if key == 'switch' else section[section.index('_R'):]
        names[name] = key
    for key, (_, _, part) in OUTSIDE.items():
        symbol, = {s for v in parts.values() for _, _, _, s in v['rela'] if part in s}
        names[symbol] = key
    names['memcpy'] = 'memcpy'
    names[parts['outer']['section']] = 'outer'
    return names


def link(d, lld, parts, names):
    linked, scripts = {}, {}
    for which, flags, keys, slot, expected in [
        ('writers', '-shared -Bsymbolic', set(parts)-{'reserve'}, 'memcpy', (6, 0, 'memcpy')),
        ('growth', '-pie --entry=0', {'reserve'}, 'failure', (8, VA['error'], ''))]:
        script = (HERE/(which+'.ld')).read_text(encoding="utf-8")
        for name, key in names.items():
            script = script.replace('@'+key+'@', name)
        assert '@' not in script
        scripts[which] = script
        (d/(which+'.ld')).write_text(script, encoding="utf-8")
        inputs = sorted({parts[k]['obj'] for k in keys})
        run(d, [lld, *LINK.split(), *flags.split(), '-T', which+'.ld', '-o', which+'.elf', *inputs])
        f = read_elf(d/(which+'.elf'))
        r, = f.get_section_by_name('.rela.dyn').iter_relocations()
        symbol = f.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
        assert r['r_offset'] == VA[slot] and (r['r_info_type'], r['r_addend'], symbol) == expected
        for key in keys:
            s = f.get_section_by_name('.'+key)
            assert s['sh_addr'] == VA[key] and s.data_size == LAYOUT[key][1]
            linked[key] = s.data()
    return linked, scripts


def refs(code, va):
    found = {}
    pos = va
    for i in MD.disasm(code, va):
        assert i.address == pos
        pos += i.size
        for op in i.operands:
            if op.type == X86_OP_IMM and i.mnemonic == 'call':
                assert i.imm_size == 4
                off, dest = i.imm_offset, op.imm
            elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                assert i.disp_size == 4 and i.mnemonic in ('lea', 'call')
                off, dest = i.disp_offset, pos+op.mem.disp
            else:
                continue
            found[i.address-va+off] = [hex(dest), hex(i.address), i.bytes.hex()]
    assert pos == va+len(code)
    return found


def local_edges(d, parts, names):
    """Prove that the host executable tested uses the same lowered calls as the slices."""
    f = read_elf(d/'app')
    syms = f.get_section_by_name('.symtab')
    text = f.get_section_by_name('.text')
    dyn = {r['r_offset']: r for r in f.get_section_by_name('.rela.dyn').iter_relocations()}
    local = {}
    for key in LAYOUT.keys()-{'switch'}:
        name, = [n for n, role in names.items() if role == key and n.startswith('_R')]
        sym, = syms.get_symbol_by_name(name)
        pc = sym['st_value']
        start = pc - text['sh_addr']
        code = text.data()[start:start+sym['st_size']]
        assert len(code) == LAYOUT[key][1]
        original = bytes.fromhex(parts[key]['raw'])
        edges = refs(code, pc)
        mask = {i+j for i, *_ in parts[key]['rela'] for j in range(4)}
        assert all(a == b or i in mask for i, (a, b) in enumerate(zip(code, original, strict=True)))
        assert set(edges) == {i for i, *_ in parts[key]['rela']}
        for off, ty, _, name in parts[key]['rela']:
            address = int(edges[off][0], 16)
            if ty == 4:
                dest, = syms.get_symbol_by_name(name)
                assert address == dest['st_value']
            elif ty == 2:
                assert names[name] == 'switch' and key == 'outer'
                rodata = f.get_section_by_name('.rodata')
                index = address - rodata['sh_addr']
                assert 0 <= index <= rodata.data_size - 24
                cells = struct.unpack_from('<6i', rodata.data(), index)
                for offset, _, addend, _ in parts['switch']['rela']:
                    assert address + cells[offset//4] == pc + addend - offset
            else:
                assert ty == 9
                slot = dyn[address]
                if name == 'memcpy':
                    assert slot['r_info_type'] == 6 and slot['r_addend'] == 0
                    assert f.get_section_by_name('.dynsym').get_symbol(slot['r_info_sym']).name == name
                else:
                    dest, = syms.get_symbol_by_name(name)
                    assert names[name] == 'error' and slot['r_info_type'] == 8
                    assert slot['r_addend'] == dest['st_value']
        local[key] = dict(start=hex(pc), edges=edges)
    return local


def target(image, va, n):
    at = image.offset(va)
    assert image.offset(va+n-1) == at+n-1
    return image.blob[at:at+n]


def target_checks(image):
    for key, (va, n, _) in (LAYOUT | OUTSIDE | {'caller': (0x232b860, 329, '')}).items():
        if key != 'switch':
            assert image.exact_fde(va) == (va, va+n)
    caller = refs(target(image, 0x232b860, 329), 0x232b860)
    edge, = [r for r in caller.values() if r[0] == hex(VA['outer'])]
    assert edge[1] == '0x232b91a'
    slots = {slot: [ty, add, sym] for slot, ty, add, sym in image.relocations()
             if slot in (VA['memcpy'], VA['failure'], 0x64df480, 0x64df588)}
    for slot, dest in cases.prior.SLOTS.items():
        assert slots[slot] == [8, dest, 0]
    ty, add, index = slots[VA['memcpy']]
    assert (ty, add) == (6, 0)
    s = image.named
    offset, = struct.unpack_from('<I', image.blob, s['.dynsym']['offset']+24*index)
    start = s['.dynstr']['offset']+offset
    assert image.blob[start:start+7] == b'memcpy\0'
    return dict(caller=edge, slots={hex(k): v for k, v in slots.items()},
                external={k: [hex(va), n, sha(target(image, va, n))] for k, (va, n, _) in OUTSIDE.items()})


def verify_fields(image, parts, names, linked):
    for key, (va, length, _) in LAYOUT.items():
        item = parts[key]
        obj = bytes.fromhex(item['raw'])
        assert length == len(obj)
        code = linked[key]
        observed = target(image, va, length)
        mask = set()
        wanted = {}
        for off, ty, addend, name in item['rela']:
            role = names[name]
            dest = VA[role]
            assert obj[off:off+4] == bytes(4) and not mask.intersection(range(off, off+4))
            mask.update(range(off, off+4))
            if key == 'switch':
                assert role == 'outer' and ty == 2
                assert 0 <= addend-off < LAYOUT['outer'][1]
            else:
                assert addend == -4
                assert ty == (9 if role in ('error', 'memcpy') else 2 if role == 'switch' else 4)
                if role == 'error':
                    dest = VA['failure']
                wanted[off] = hex(dest)
            # Independent arithmetic check of actual LLD output. No changes to the input bytes.
            assert struct.unpack_from('<i', code, off)[0] == dest+addend-va-off
        diffs = [i for i, (a, b) in enumerate(zip(obj, observed, strict=True)) if a != b]
        assert set(diffs) <= mask, (key, diffs)
        edges = {}
        if key != 'switch':
            edges = refs(observed, va)
            assert {i: e[0] for i, e in edges.items()} == wanted
        else:
            assert len(mask) == 24
            pcs = {i.address for i in MD.disasm(linked['outer'], VA['outer'])}
            assert all(va+n in pcs for n in struct.unpack('<6i', code))
        assert code == observed, key
        item.update(va=hex(va), file_offset=hex(image.offset(va)), length=length,
                    placed=code.hex(), target_sha=sha(observed), raw_differences=diffs,
                    nonfield_equal=length-len(mask), raw_equal=length-len(diffs), placed_equal=length,
                    target_references=edges)
    # The seven reserve displacements must each independently select the single lower helper.
    scalar = parts['scalar']
    assert [r[0] for r in scalar['rela']] == [310, 366, 422, 482, 538, 598, 654]
    assert all(names[r[3]] == 'reserve' for r in scalar['rela'])
    for off in scalar['raw_differences']:
        damaged = bytearray(linked['scalar'])
        damaged[off] ^= 1
        refs_after = refs(bytes(damaged), VA['scalar'])
        assert sum(v[0] != hex(VA['reserve']) for v in refs_after.values()) == 1
    assert len(scalar['raw_differences']) == 28


def prior_candidate(record):
    # Only initial capture consults Git. A later replacement of this ID cannot hide the old result.
    if record:
        registry = subprocess.check_output(
            ['git', 'show', BASE+':research/byte-windows/dep-vendored-crates-01.json'], cwd=ROOT)
        old, = [r for r in json.loads(registry)['windows'] if r['start'] == VA['scalar']]
    else:
        old = json.loads((HERE/'candidate.json').read_text(encoding="utf-8"))['windows'][0]['prior_candidate']
    assert sha(json.dumps(old, sort_keys=True).encode()) == OLD
    return old


def candidate(old, scalar, data):
    src = old['source']
    before = (ROOT/src['path']).read_bytes()[src['offset']:src['offset']+680]
    assert sha(before) == src['body_sha256'] and before == bytes.fromhex(scalar['raw'])
    path = old['relocations']['path']
    obj = json.loads((ROOT/path).read_text(encoding="utf-8"))
    for k in old['relocations']['pointer']:
        obj = obj[k]
    assert obj == [dict(offset=o, kind=t, width=4, addend=a) for o, t, a, _ in scalar['rela']]
    assert sha(data) == old['target_body_sha256'] and old['end'] == VA['scalar']+680
    packet = HERE.relative_to(ROOT).as_posix()
    row = dict(old, prior_candidate=old, relocations=None, evidence=packet+'/records.json',
               source=dict(path=packet+'/scalar.bin', offset=0, length=len(data),
                           encoding='binary', body_sha256=sha(data)),
               source_kind='Independently compiled ordered u64 writer, conditional LLD placement',
               boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO function. Seven PLT32 calls '
                              'to one RawVec reserve symbol. Same object bytes as the vendored census.')
    return dict(schema_version=1, windows=[row])


def experiment(lld, img, stub):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        d = Path(tmp)
        src = compile_probe(d, stub)
        parts = objects(d)
        stream = run(d, ['./app'])
        rows = list(cases.parse(stream))
        result = dict(inputs=src, output_sha=sha(stream))
        if stub:
            assert len(bytes.fromhex(parts['scalar']['raw'])) == 291
            result['sections'] = {k: parts[k] for k in ('scalar', 'outer', 'fixed')}
        else:
            names = bindings(parts)
            linked, scripts = link(d, lld, parts, names)
            verify_fields(img, parts, names, linked)
            result.update(sections=parts, scripts=scripts, local=local_edges(d, parts, names))
        return result, rows


def vectors(img, actual, control, parts):
    target_rows, seen = cases.observations(img)
    assert actual == [r[:2] for r in target_rows]
    # Change V1's second integer from +8 to +16, preserving the call destinations.
    assert target(img, 0x2cd6fe5, 4).hex() == '488b4b08'
    wrong, _ = cases.observations(img, {0x2cd6fe8: 16})
    bad_stub, bad_load = Counter(), Counter()
    lines = ['kind\tinputs_decimal\tspare\tcap\tlen\trequests_target\tbytes_or_sha256\t'
             'stub_cap\tstub_len\tstub_bytes_or_sha256\tload_mutation_diff']
    def show(buf):
        return buf.hex() if len(buf) < 100 else 'sha256='+sha(buf)
    for case, t, s, m in zip(cases.samples(), target_rows, control, wrong, strict=True):
        kind, values, free = case
        cap, data, requests = t
        if s != t[:2]:
            bad_stub[kind] += 1
        if m[:2] != t[:2]:
            bad_load[kind] += 1
        cols = [kind, ','.join(map(str, values)), free, cap, len(data), ','.join(map(str, requests)) or '-',
                show(data), s[0], len(s[1]), show(s[1]), int(m[:2] != t[:2])]
        lines.append('\t'.join(map(str, cols)))
    assert bad_stub == {'u64': 110, 'pair': 232, 'fixed': 58}
    assert bad_load == {'pair': 290}
    hits = {}
    for kind, reached in seen.items():
        hits[kind] = {k: [site for _, site, _ in v['target_references'].values() if int(site, 16) in reached]
                      for k, v in parts.items() if k != 'switch'}
    for role in ('scalar', 'fixed'):
        sites = {r[1] for r in parts[role]['target_references'].values()}
        for kind in (('u64', 'pair', 'fixed') if role == 'scalar' else ('fixed',)):
            assert set(hits[kind][role]) == sites
    return ('\n'.join(lines)+'\n').encode(), dict(count=len(actual), stub=dict(bad_stub),
                                               load_mutation=dict(bad_load), calls_reached=hits)


def pretty(obj):
    return (json.dumps(obj, sort_keys=True, indent=2)+'\n').encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--record', action='store_true', help='export the original results in this packet')
    args = ap.parse_args()
    WORK.mkdir(exist_ok=True)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    image = cases.X.load_image(ROOT/'artifacts/node/115/hl-node', SHA)
    info = target_checks(image)
    old = prior_candidate(args.record)
    compiler = run(WORK, ['rustc', '+1.95.0', '-Vv']).decode().strip()
    assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler
    sysroot = run(WORK, ['rustc', '+1.95.0', '--print', 'sysroot']).decode().strip()
    lld = Path(sysroot)/'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    print(HERE.name, '#3907', 'base', BASE, flush=True)
    print('node115', SHA)
    print(compiler)
    print(run(WORK, [lld, '-flavor', 'gnu', '--version']).decode().strip())
    print('rustc +1.95.0', FLAGS, LIB)
    print('rustc +1.95.0', FLAGS, APP)
    print('serial ThinLTO, Linux x86-64, one CPU')
    before, control = experiment(lld, image, True)
    print('stub length 291, output', before['output_sha'], flush=True)
    a, actual = experiment(lld, image, False)
    print('complete build 1', a['output_sha'], flush=True)
    b, repeat = experiment(lld, image, False)
    assert a == b and actual == repeat
    print('complete build 2', b['output_sha'], 'identical measured records')
    parts = a['sections']
    for k in ('outer', 'fixed'):
        assert before['sections'][k]['raw'] == parts[k]['raw']
    counts = Counter()
    for k in LAYOUT:
        s = parts[k]
        print(k, s['va'], 'length', s['length'], 'raw', s['raw_equal'], 'nonfield',
              s['nonfield_equal'], 'RELA', len(s['rela']), 'placed', s['placed_equal'])
        counts.update(r[1] for r in s['rela'])
    print('RELA types incl switch', sorted(counts.items()), 'rejected 28/28 reserve displacement mutations')
    tests, summary = vectors(image, actual, control, parts)
    print('exact wire and capacity', summary['count'], 'stub differences', summary['stub'],
          'changed load differences', summary['load_mutation'])
    raw = bytes.fromhex(parts['scalar']['placed'])
    row = candidate(old, parts['scalar'], raw)
    records = dict(base=BASE, target=SHA, observations=info, control=before, rebuilt=a, behavior=summary,
                   comparison='2 identical fresh builds, object vs conditional LLD sections',
                   tools={p: sha((ROOT/'tools'/p).read_bytes()) for p in ('x86_115.py', 'elf_index.py', 'fde_extents.py')})
    for filename, data in [('records.json', pretty(records)), ('vectors.tsv', tests),
                           ('scalar.bin', raw), ('candidate.json', pretty(row))]:
        if args.record:
            (HERE/filename).write_bytes(data)
        else:
            assert (HERE/filename).read_bytes() == data, filename
        print(filename, sha(data))
    print('PASS. One replacement candidate, no registration.')


if __name__ == '__main__':
    main()
