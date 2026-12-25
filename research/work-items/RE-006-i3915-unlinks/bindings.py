"""Follow the finalizers' directly called helpers. Supplemental evidence only."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import compare as c
import target as t
from target import HERE, ROOT, SHA, x

CORE = 0x243a3b0
ROW, CHILD = 0x2437740, 0x230af10
HOUSE = 0x2a8b370
PRICE = 0x24c8ac0
SWAP = 0x26f5d10
ASSETS = [0, 1, 9999, 10000, 10001, 19999, 20000, 29999, 30000, 2**63, 2**64-1]
LENS = [0, 1, 2, 3]


def fde(image, entry):
    a, b = image.exact_fde(entry)
    assert a == entry
    return c.raw(image, a, b-a)


def group(image, n, asset, lsda):
    w = t.initial(image, False)
    area = w.zero(3 * 0x510)
    w.words(w.S + 0x7c0, 3, area, n)
    before = w.b(area, 3 * 0x510)
    step = w.step
    events = []
    w.steps = 0
    w.stubbed.clear()
    w.real.hit.clear()

    def monitor(ins):
        if ins.va in (0x2a8b3a9, 0x2a8b3e8):
            assert ins.target == 0x44e0810 and w.u(w.regs[x.RDI], 2) == 342
            events.append('drop')
        if ins.va == 0x2a8b3da:
            assert w.get(ins.a, 8) == 0x1680c30
            assert (w.regs[x.RDI], w.regs[x.RSI]) == (0x7d3212, 43)
            assert w.u(w.regs[x.RDX], 2) == 342
            assert (w.regs[x.RCX], w.regs[x.R8]) == (0x648c5f8, 0x648b9a8)
            events.append('unwrap')
            w.regs[x.RAX] = 0xdeadbeef
            w.regs[x.RDX] = 0
            return lsda
        if ins.va == 0x2a8b3f0:
            assert ins.target == 0x63f0a50 and w.regs[x.RDI] == 0xdeadbeef
            events.append('resume')
            raise t.Unwind
        return step(ins)

    w.step = monitor
    try:
        result = w.call(HOUSE, (w.S, asset))
        assert events == ['drop'] and asset // 10000 < n
        assert result == area + 0x510 * (asset // 10000)
        index = (result - area) // 0x510
    except t.Unwind:
        assert events == ['unwrap', 'drop', 'resume'] and asset // 10000 >= n
        index = -1
    assert 0x44e0810 in w.real.hit and not w.stubbed
    assert w.b(area, 3 * 0x510) == before
    return dict(n=n, asset=asset, index=index, calls=events, steps=w.steps)


def drops(image, entry, label, model):
    w = t.initial(image, False)
    expected = []
    actual = []
    names = {}
    live = dict(w.live)

    def reserve(address, name, count, capacity, width, alignment):
        if capacity:
            pointer = t.owned(w, capacity * width)
            names[pointer] = name
        else:
            pointer = alignment
        w.words(address, capacity, pointer, count)
        return pointer

    def release(pointer):
        if pointer in names:
            expected.append([names[pointer], w.live[pointer], 0])

    def row(at, path, data):
        coin, condition, name, spare, children = data
        for size, offset, tag in ((coin, 0, '.coin'), (condition, 24, '.condition')):
            release(reserve(at+offset, path+tag, size // 2, size, 1, 1))
        array = reserve(at+48, path+'.children', len(children), len(children)+spare, 168, 8)
        for j, child in enumerate(children):
            row(array+j*168, path+f'[{j}]', child)
        release(array)
        release(reserve(at+72, path+'.name', name // 2, name, 1, 1))

    obj = w.zero(184)
    if entry == CORE:
        children, builder = model
        release(reserve(obj+48, 'children', children // 2, children, 8, 8))
        if builder is None:
            w.words(obj+88, 2**63)
        else:
            release(reserve(obj+88, 'builder', builder // 2, builder, 32, 8))
    else:
        row(obj, 'root', model)
    free = w.slots[t.r.FREE]

    def track(cpu):
        a, size, flags = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        actual.append([names[a], size, flags])
        return free(cpu)

    w.steps = 0
    w.real.hit.clear()
    w.stubbed.clear()
    w.calls[t.r.FREE] = w.slots[t.r.FREE] = track
    try:
        w.call(entry, (obj,))
    finally:
        w.calls[t.r.FREE] = w.slots[t.r.FREE] = free
    assert actual == expected and w.live == live, (label, actual, expected)
    assert w.stubbed.get('free', 0) == len(expected)
    assert set(w.stubbed) <= {'free'}
    return dict(entry=hex(entry), case=label, model=model, releases=actual, steps=w.steps)


def replay(image):
    _, records = c.eh_frame_records(image.blob)
    [fn] = [v for v in records if v['start'] == HOUSE]
    _, regions = c._decode_lsda(lambda a,n: (image.offset(a), c.raw(image,a,n)), fn['lsda'], HOUSE)
    [pad] = [p for a,n,p,action in regions if a <= 0x2a8b3df < a+n and not action]
    assert pad == 0x2a8b3e2
    groups = [group(image, n, a, pad) for n in LENS for a in ASSETS]
    empty = [0, 0, 0, 0, []]
    leaf = [5, 3, 7, 1, []]
    rows = [('empty', empty), ('spare', [0, 0, 0, 3, []]), ('leaf', leaf),
            ('nested', [10, 12, 14, 1, [leaf, empty, [1, 2, 8, 0, [empty, leaf]]]])]
    cleaned = [drops(image, entry, name, model)
               for entry in (ROW, CHILD) for name, model in rows]
    for kids in (0, 1, 5):
        for builder in (None, 0, 1, 3):
            cleaned.append(drops(image, CORE, f'{kids}/{builder}', [kids, builder]))
    print('house lookups', len(groups), 'unwinds', sum(g['index'] < 0 for g in groups),
          'drop probes', len(cleaned), 'released buffers', sum(len(g['releases']) for g in cleaned))
    return dict(groups=groups, drops=cleaned, landing_pad=hex(pad), table=hex(fn['lsda']))
AUX = HERE / 'helper'
ADAPTER = HERE.parent / 'RE-002-node115-alloc-ring-row-units/probe.rs'
PRIOR = HERE.parent / 'RE-002-node115-indexmap-raw-groups-link/linked-comparison.json'


def substitution(text, before, after):
    assert text.count(before) == 1
    return text.replace(before, after)


def prepare(folder, probes):
    # Keep the peer, row construction, L1Map and original test oracle intact.
    # Distinguish the exact panic payload instead of classifying arbitrary unwraps.
    dest = folder / c.SOURCE
    dest.mkdir(parents=True)
    (folder / 'src').symlink_to(ROOT / 'src', target_is_directory=True)
    for filename in ('display.rs', 'peer.rs', 'vectors.txt'):
        shutil.copyfile(HERE / filename, dest / filename)
    shutil.copyfile(AUX/'clearinghouses.rs', dest/'clearinghouses.rs')
    adapter, rest = ADAPTER.read_text().split('#[allow(dead_code)]', 1)
    assert 'static ALLOCATOR:' in adapter and 'mod l1_map;' in rest
    code = (HERE/'lib.rs').read_text()
    code = substitution(code, 'impl Level {', 'mod clearinghouses;\nimpl Level {')
    code = substitution(code, '.expect("group")',
                        '.ok_or(clearinghouses::Error::InvalidPerpDex).unwrap()')
    code = substitution(code, 'if SPOT || is_rest {', '''
        if !SPOT && is_rest {
            let _ = ctx.house_mut(self.asset);
        }
        if SPOT || is_rest {''')
    code += '\nmod allocator {\n' + adapter + '\n}\n'
    (dest/'lib.rs').write_text(code)
    test = (HERE/'differential.rs').read_text()
    test = substitution(test, '"group" => "group",',
                        '_ if s == "called `Result::unwrap()` on an `Err` value: '
                        'Invalid perp DEX" => "group",')
    test += '\n' + (AUX/'groups.rs').read_text()
    (dest/'differential.rs').write_text(test)
    (dest/'group-probes.txt').write_text(''.join(
        f"{g['n']} {g['asset']} {g['index']}\n" for g in probes['groups']))
    return {f.name: c.sha(f.read_bytes()) for f in sorted(dest.iterdir())}


def rebuild(folder, probes):
    deps = folder/'deps'
    original, _, peer, options = c.compile_crate(deps)
    info = prepare(folder, probes)
    out = folder/'obj'
    out.mkdir()
    # rust-src expands the standard library path in panic locations.
    # Use rustc's own virtual source tree on hosts with either installation.
    sysroot = subprocess.check_output([*c.RUSTC, '--print', 'sysroot'], text=True).strip()
    version = subprocess.check_output([*c.RUSTC, '-vV'], text=True)
    commit, = (line.split()[1] for line in version.splitlines() if line.startswith('commit-hash:'))
    assert commit == '59807616e1fa2540724bfbac14d7976d7e4a3860'
    common = [*c.RUSTC, str(c.SOURCE/'lib.rs'), '-L', 'dependency='+str(deps),
              '--extern', 'indexmap='+str(deps/'libindexmap.rlib'),
              '--remap-path-prefix='+str(folder)+'=.',
              f'--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{commit}']
    subprocess.run([*common, *options['flags'], '--out-dir', str(out)], cwd=folder, check=True)
    functions, _ = c.read_objects(out)
    assert original[peer][0] == functions[peer][0]
    assert c.sha(original[peer][0]) == 'd6fe048a2b1dc08ae23f03ee8f1597742733ddf57bce1a455362fc127e29fdda'
    for level in ('0', '3'):
        exe = folder/('tests'+level)
        subprocess.run([*common, '--test', '--edition=2024', '--crate-name', 'book_unlink',
                        '-Copt-level='+level, '-Coverflow-checks=yes', '-o', str(exe)],
                       cwd=folder, check=True)
        subprocess.run([str(exe), '--test-threads=1'], cwd=folder, check=True)
    return functions, out, dict(projected_sources=info, options=options, previous_peer=c.sha(original[peer][0]))


def sections(folder, symbol):
    """Keep the object which defines each referenced section symbol."""
    matches = []
    for path in sorted(folder.glob('*.o')):
        obj = c.ELFFile(c.io.BytesIO(path.read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        if any(s.name == symbol and isinstance(s['st_shndx'], int) for s in syms.iter_symbols()):
            matches.append((obj, syms))
    [pair] = matches
    return pair


def content(pair, name):
    obj, syms = pair
    data = obj.get_section_by_name(name).data()
    extra = []
    rel = obj.get_section_by_name('.rela'+name)
    for v in rel.iter_relocations() if rel else ():
        ref = syms.get_symbol(v['r_info_sym'])
        sec = ref['st_shndx']
        sec = obj.get_section(sec) if isinstance(sec, int) else None
        key = ref.name or sec.name
        assert v['r_info_type'] == 1
        extra.append((v['r_offset'], key, v['r_addend'], sec))
    return data, extra


def location(pair, name):
    data, extra = content(pair, name)
    zero, size, line, col = struct.unpack('<QQII', data)
    [(at, _, pos, sec)] = extra
    assert zero == at == 0
    filename = sec.data()[pos:pos+size].decode()
    return filename, line, col

def native(image):
    # Both consumers are outside the helper FDEs. Keep the recorded native
    # entries, including call sites that never ran during the 269 cases.
    old = json.loads((HERE/'execution.json').read_text())
    assert old['target'] == SHA
    hits = old['observed_calls']
    refs = {}
    callers = {}
    for fn in (t.PERP, t.SPOT):
        for ins in c.disassemble(fde(image, fn), fn):
            if ins.mnemonic == 'call' and ins.operands[0].type == c.X86_OP_IMM:
                target = ins.operands[0].imm
                if target in (CORE, ROW, HOUSE, PRICE, SWAP):
                    actual = hits.get(hex(ins.address))
                    assert actual is None or actual == hex(target)
                    callers.setdefault(target, []).append(dict(native=c.encode(ins), replay=bool(actual)))
            if fn == t.PERP:
                for label, site in [('sdallocx', 0x23d02df), ('sdallocx', 0x23d0304),
                                    ('panic_in_cleanup', 0x23d04e8), ('resume', 0x23d05b7),
                                    ('error_drop', 0x23cf2dc), ('unwrap_failed', 0x23d0451),
                                    ('unwrap_message', 0x23d042f), ('vtable', 0x23d0436),
                                    ('immutable_location', 0x23d043d)]:
                    if ins.address != site:
                        continue
                    operand = ins.operands[-1]
                    dst = operand.imm if operand.type == c.X86_OP_IMM else c.rip(ins, operand)
                    ref = refs.setdefault(label, dict(address=dst, witnesses=[]))
                    assert ref['address'] == dst
                    ref['witnesses'].append(c.encode(ins))
    assert {a: len(b) for a,b in callers.items()} == {CORE:2, ROW:4, HOUSE:1, PRICE:2, SWAP:2}
    for label, dest in [('sdallocx', t.r.FREE), ('panic_in_cleanup', 0x1680cab),
                        ('unwrap_failed', 0x1680c30)]:
        assert image.relative()[refs[label]['address']] == dest
        refs[label]['target'] = hex(dest)
    plt = refs['resume']['address']
    ins = next(c.MD.disasm(c.raw(image, plt, 16), plt))
    assert t.r.imports(image)[c.rip(ins, ins.operands[0])] == '_Unwind_Resume'
    table = refs['vtable']['address']
    assert image.relative()[table] == refs['error_drop']['address'] == 0x44e0810
    assert image.relative()[table+24] == 0x46ef6d0
    assert struct.unpack('<QQ', c.raw(image, table+8, 16)) == (112,16)
    filename = 'l1/src/dex_registry/clearinghouses.rs'
    old = refs['immutable_location']['address']
    assert image.location(old, image.relative()) == (filename,11,29)
    # This adjacent panic coordinate and the child copy's base are native
    # placement observations. Check the data object and the independent
    # recursive target explicitly, without claiming independent discovery.
    assert image.location(old+24, image.relative()) == (filename,17,33)
    refs['mutable_location'] = dict(address=old+24, native=[filename,17,33])
    instructions = list(c.MD.disasm(fde(image, CHILD), CHILD))
    assert sum(i.size for i in instructions) == len(fde(image, CHILD))
    [tail] = [i for i in instructions if i.mnemonic == 'jmp' and i.operands[0].type == c.X86_OP_MEM]
    assert c.rip(tail, tail.operands[0]) == refs['sdallocx']['address']
    calls = [i for i in instructions
             if i.mnemonic == 'call' and i.operands[0].type == c.X86_OP_IMM and
             i.operands[0].imm == CHILD]
    assert len(calls) == 2
    refs['child'] = dict(address=CHILD, witnesses=[c.encode(i) for i in calls])
    return refs, callers


def swap_fields(image, body, fields, pair):
    previous = json.loads(PRIOR.read_text())
    assert previous['target_sha256'] == SHA
    [before] = [a for a in previous['records'] if a['id'].endswith('26f5d10')]
    assert before['target_body_sha256'] == c.sha(fde(image, SWAP))
    assert before['unlinked_sha256'] == c.sha(body)
    placed = []
    for field, saved in zip(fields, before['fields'], strict=True):
        assert all(field[k] == saved[k] for k in ('kind','offset','addend'))
        dest = saved['destination']
        label = saved['role']
        if label == 'location':
            local = location(pair, field['name'])
            path, line, col = image.location(dest, image.relative())
            assert path.endswith('/'+local[0]) and (line,col) == local[1:]
            evidence = local
        elif label == 'message':
            text, rel = content(pair, field['name'])
            assert not rel and text == c.raw(image, dest, len(text)) == b'index not found'
            evidence = text.decode()
        else:
            assert label == 'GOT' and field['name'] == saved['name']
            support = saved['support']
            callee = support if isinstance(support, int) else support['callee']
            assert image.relative()[dest] == callee
            evidence = hex(callee)
        placed.append(dict(field, destination=dest, role=label, support=evidence))
    return placed


def glue_fields(image, entry, fields, pair, refs, child):
    fixed = []
    for f in fields:
        name = f['name']
        if name == 'sdallocx':
            label, kind = 'sdallocx', 9
        elif name.endswith('16panic_in_cleanup'):
            label, kind = 'panic_in_cleanup', 9
        elif name == '_Unwind_Resume':
            label, kind = 'resume', 4
        elif name == child:
            assert entry in (CHILD, ROW)
            label, kind = 'child', 4
        else:
            assert entry == HOUSE
            if name.endswith('13unwrap_failed'):
                label, kind = 'unwrap_failed', 9
            elif '..clearinghouses..Error$GT$' in name:
                assert 'drop_in_place' in name
                label, kind = 'error_drop', 4
            else:
                data, rel = content(pair, name)
                kind = 2
                if len(data) == 43:
                    label = 'unwrap_message'
                    assert not rel and data == c.raw(image, refs[label]['address'], 43)
                elif len(data) == 32:
                    label = 'vtable'
                    assert data == c.raw(image, refs[label]['address'], 32)
                    [(a, drop, xoff, _), (b, fmt, yoff, _)] = rel
                    assert (a,b,xoff,yoff) == (0,24,0,0)
                    assert any(r['name'] == drop for r in fields)
                    assert '..clearinghouses..Error$u20$as$u20$core..fmt..Debug' in fmt
                    refs[label]['source'] = [drop, fmt]
                else:
                    label = 'mutable_location'
                    path, line, col = location(pair, name)
                    assert path.endswith('/clearinghouses.rs')
                    refs[label]['local'] = [path, line, col]
        assert f['kind'] == kind
        fixed.append(dict(f, role=label, destination=refs[label]['address']))
    return fixed


def verify(image, folder, functions):
    refs, callers = native(image)
    rows = [n for n in functions if '..display..Row$GT$' in n and 'drop_in_place' in n]
    [row] = [n for n in rows if '.llvm.' not in n]
    [child] = [n for n in rows if '.llvm.' in n]
    assert child.startswith(row+'.llvm.')
    [core] = [n for n in functions if '..Core$GT$' in n and 'drop_in_place' in n]
    [house] = [n for n in functions if '9house_mut' in n]
    strings = {key:[r['name'].removeprefix('.text.') for r in functions[key][1]]
               for key in ('cancel_perp', 'cancel_spot')}
    direct = set(strings['cancel_perp']) & set(strings['cancel_spot'])
    assert row in direct and house in strings['cancel_perp'] and house not in strings['cancel_spot']
    [swap] = [n for n in direct if '16swap_remove_full' in n]
    # VecDeque binary_search_by is present directly in alloc. The actual
    # ring_index wrapper emitted in this build has a different prologue.
    price = sorted(n for n,(b,_) in functions.items() if '16binary_search_by' in n and len(b)==357)
    assert price and all(functions[n] == functions[price[0]] for n in price)
    symbols = {CORE:core, ROW:row, CHILD:child, HOUSE:house, SWAP:swap, PRICE:price[0]}
    output = dict(external=refs, fdes={}, price_instances=price)
    raw, linked = b'', b''
    for entry, name in symbols.items():
        body, rel = functions[name]
        native_bytes = fde(image, entry)
        assert len(body) == len(native_bytes)
        if entry == SWAP:
            fields = swap_fields(image, body, rel, sections(folder, name))
        else:
            pair = sections(folder, name) if entry == HOUSE else None
            fields = glue_fields(image, entry, rel, pair, refs, child)
        placed = c.relocate(body, entry, fields)
        assert placed == native_bytes
        rejected = []
        for idx, field in enumerate(fields):
            wrong = fields.copy()
            wrong[idx] = dict(field, destination=field['destination']+1)
            assert c.relocate(body, entry, wrong) != native_bytes
            rejected.append(field['offset'])
        if entry == ROW:
            wrong = [dict(f, destination=ROW) if f['role'] == 'child' else f for f in fields]
            assert c.relocate(body, ROW, wrong) != native_bytes
        if entry == HOUSE:
            wrong = [dict(f, destination=refs['immutable_location']['address'])
                     if f['role'] == 'mutable_location' else f for f in fields]
            assert c.relocate(body, HOUSE, wrong) != native_bytes
        out = dict(name=name, offset=len(raw), length=len(body), callers=callers.get(entry, []),
                   symbol_references={k:v.count(name) for k,v in strings.items()},
                   original=c.sha(body), placed=c.sha(placed),
                   unplaced_comparison=c.compare(body, native_bytes, rel),
                   placed_comparison=c.compare(placed, native_bytes, []),
                   fields=fields, destination_controls=rejected)
        output['fdes'][hex(entry)] = out
        raw += body
        linked += placed
        print(hex(entry),len(body),len(fields),'raw equal after placement',c.sha(placed))
    assert len(raw) == len(linked) == 1920
    count = sum(len(r['fields']) for r in output['fdes'].values())
    assert count == 50
    output.update(control_count=count, raw=c.sha(raw), placed=c.sha(linked))
    variants = {}
    for key, start in [('cancel_perp', t.PERP), ('cancel_spot', t.SPOT)]:
        a, rr = functions[key]
        b = fde(image, start)
        assert len(a) != len(b)
        variants[key] = dict(offset=len(raw), original=c.sha(a), target=c.sha(b), fields=rr,
                             length=len(a), target_length=len(b))
        raw += a
    output['unmatched_finalizers'] = variants
    return output, raw, linked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', action='store_true')
    args = parser.parse_args()
    image = x.load_image(expected=SHA)
    probes = replay(image)
    with tempfile.TemporaryDirectory() as work:
        functions, out, compile_info = rebuild(Path(work), probes)
        result, objects, placed = verify(image, out, functions)
    relevant = [ADAPTER, PRIOR, HERE/'compare.py', HERE/'target.py', HERE/'vectors.txt']
    sources = {str(p.relative_to(ROOT)):c.sha(p.read_bytes()) for p in relevant}
    record = dict(target=SHA, native_probes=probes, bindings=result, compile=compile_info,
                  inputs=sources, source_inputs=c.cargo_source_hashes(),
                  toolchain=subprocess.check_output([*c.RUSTC,'-vV'], text=True).splitlines())
    for name, blob in [('helper-unplaced.bin',objects), ('helper-placed.bin',placed),
                       ('bindings.json',(json.dumps(record,sort_keys=True,indent=2)+'\n').encode())]:
        path = HERE/name
        if args.capture:
            path.write_bytes(blob)
        assert path.read_bytes() == blob, name
        print(name, len(blob), c.sha(blob))
    print('6 helper FDEs, 1920 bytes, 50 independent displacement mutations rejected')
    print('both cancellation bodies still have unequal lengths')


if __name__ == '__main__':
    main()
