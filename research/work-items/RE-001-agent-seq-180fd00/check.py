"""RE-001 #3914. Compare the AgentTracker dispatcher and its copied-byte arm."""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
from compare import c, edge, fde_extents, imports, sha, unwind

V, P, T = 0x180fd00, 0x1a59020, 0x47e7620
LABELS = {V: 'AgentTracker MessagePack copied-byte sequence visitor with wrapped extra agents',
          P: 'AgentTracker MessagePack any_inner with wrapped extra agents'}
FIELDS = 'user_to_main_agent user_to_extra_agents agent_to_user address_to_nonce_set user_to_pending_agent_removals'.split()


EXPECTED_README_MD_EXACT = ['# RE-001 #3914 · AgentTracker MessagePack reader and byte visitor', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'L1-shared, base 8faabd0d99. Can one build reproduce the 14,105-byte', 'reader and its shorter copied-byte visitor? The [previous build](../RE-001-node115-agent-map-default/)', 'matched the 13,730-byte reader and 3,055-byte visitor elsewhere.', 'The [owner inventory](../RE-001-i3914-l1-shared-denominator/inventory.tsv)', 'assigns all three ranges below to L1-shared by type.', '', '## Evidence', '', 'All coordinates are ELF virtual addresses with exclusive ends. Direct calls', 'at 0x1851b1a and 0x199d4b6 reach 0x1a59020. The reader compares the keys', 'user_to_main_agent, user_to_extra_agents, agent_to_user, address_to_nonce_set', 'and user_to_pending_agent_removals. It calls 0x180fd00 at 0x1a5a22c.', 'The second reader at 0x4a92560 calls 0x47e7620 at 0x4a9374b.', '', '| FDE | Bytes | Raw equal | Equal outside fields | Fields | LSDA bytes |', '| --- | ---: | ---: | ---: | ---: | ---: |', '| [0x180fd00,0x18108d2) | 3026 | 2762 | 2752 | 67 | 148 |', '| [0x1a59020,0x1a5c739) | 14105 | 13382 | 13349 | 189 | 408 |', '| [0x47e7620,0x47e81f2) | 3026 | 2768 | 2752 | 67 | 148 |', '', "The third row uses the first row's object body and earns no additional", 'registration. The two registered functions cover 17,131 bytes, with 16,144', 'raw equal and 16,101 equal outside the checked fields. Neither is raw equal.', 'The full FDE programs after the pointer fields and the complete object', 'exception tables agree with #115. The five dispatcher jump tables have', 'the same label offsets as their source tables.', '', '## Implementation and comparison', '', '[seq.rs](seq.rs) uses the locked RE-008 state types, including the earlier', 'IndexMap default change in a temporary build directory. The two controls', 'change one choice at a time. A plain vector of ExtraAgent produces a', '3,055-byte visitor matching 0x2f94e10. The Serde-transparent Extras', 'wrapper produces the shorter visitor. Its stack frame reserves 0x328', 'bytes instead of 0x338. Cleanup retains the nested vector pointer for', 'release after the 56-byte element loop. Both variants decode the same', 'wire shape. The wrapper is a source hypothesis.', '', 'With only the wrapped reader retained, the dispatcher is 14,100 bytes.', 'Retaining a sequence use of IgnoredAny also keeps the boolean argument', 'of its shared any_inner specialization. At 0x1a5972b the five bytes', '`ba01000000` pass 1 in EDX before the call to 0x19ccaf0 at 0x1a59730.', "That callee's 1,553 bytes also match outside fields. The additional", 'entry point is a compilation control. The original crate layout is unknown.', '', '[check.py](check.py) compares full post-ThinLTO STT_FUNC bodies, decodes', 'the FDEs independently of the start index, follows the source call', 'relocation to the exact visitor and checks each direct helper in the', 'same probe. [census.json](census.json) preserves the raw differences,', 'hashes, destination VAs, GOT bindings, control sizes, CFI and LSDA.', 'Four-byte PC32, PLT32 and GOTPCREL operands are excluded. In each', 'visitor only, two GOTTPOFF fields at offsets 480 and 1167 also require', 'the exact register-preserving IE to LE rewrite and displacement -1104.', 'Controls reject wrong registers, changed ordinary bytes, omitted call', 'fields and shorter or longer bodies. A redirected call survives byte', 'masking and fails the separate destination comparison.', '', 'The visitors match all 14 distinct internal direct callees each. They', 'share the Expected method at 0x5c4f180 and refer to the same 35-byte', 'expectation and empty hash control bytes. The checker verifies the', 'vtable layout, target method address, TLS callback addresses, overflow', 'Locations, memcpy and unwind import bindings. The parent matches 30 of', '33 internal direct callees. Three drops remain unequal, listed as', 'source/target bytes in [offline.log](offline.log). These are the', 'pending-removal option at 0x1891110 (203/328), AgentTracker at 0x18a1ab0', '(1182/1259) and main-agent map at 0x188bfc0 (172/300). No helper credit.', 'In particular the pending-removal value in seq.rs is only a probe. The', 'target drop at 0x18a1dcd calls 0x246fa80 on entries 56 bytes apart,', 'whereas the probe frees 64-byte entries without that nested drop.', 'Reader agreement therefore does not establish the pending-removal type.', 'Transitive call targets, remaining data and vtable contents, allocator,', 'TLS placement, CIE/personality linkage, the full component denominator', 'and whole-ELF identity stay open. Next isolate the drop at 0x18a1ab0.', '', '## Reproduce', '', 'Run at the repository root with Linux x86-64, rustc and Cargo 1.95.0,', 'Python 3.12.3, pyelftools 0.33 and GNU binutils. Use fresh output names.', 'The harness builds offline with the locked vendored dependencies, release', 'optimization, overflow checks and ThinLTO. The reader uses eight codegen', 'units and the driver two. The linker is true. No captured code executes.', '', '```sh', 'D=research/work-items/RE-001-agent-seq-180fd00', '(cd "$D" && sha256sum -c MANIFEST.sha256)', 'bash "$D/build.sh" l1visit84a', 'bash "$D/build.sh" l1visit84b', 'python3 -B "$D/check.py" work/l1visit84a work/l1visit84b >work/seq84.log', 'cmp "$D/offline.log" work/seq84.log', 'python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$D" --verify', "readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=000000000(180fd00|1a59020|47e7620)'", 'objdump -d -Mintel --start-address=0x1a59020 --stop-address=0x1a5c739 artifacts/node/115/hl-node', 'objdump -d -Mintel --start-address=0x180fd00 --stop-address=0x18108d2 artifacts/node/115/hl-node', '```', '', 'For regeneration append --write to check.py, refresh the manifest,', 'use --register in place of --verify and run make catalogue with the', 'packet staged. No progress gate changes.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['c5a029cf9db8945f77d87b11ccdf8e51f7caa19b28d5279b94f24c687d89c8d5  README.md', '175fe215d293d491f85756f183397e3f324bf9d0442ec060ae93721b1795f236  bodies.bin', '7ee063bf07b9ada3e994b523b8494533ebc42510463bced87aeb2e6f4c416c08  build.sh', '254b06688c9afcc7c6adcadab49642d7bef1e6e1a4b951d76efc27a68c33a58c  census.json', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '9cbe19af8907fa4f29eb2f0d47596b55b8c371285a52a9a8580110a71edfb2f8  offline.log', 'ae09dfe6d8ddf80b7abe6d9c6296a9d857ba516bdc38cce9530432c363d630ae  plan.json', '0d004940e94d21c09ac3661d5ca171fa3655e3b64cc8e1db66b4c326164d52fc  seq.rs']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def objects(path):
    return [c.Obj(p) for p in sorted(path.glob('seq_bin.libseq.*.rcgu.o.rcgu.o'))]


def select(objs, word):
    [pair] = [(o, f) for o in objs for f in o.funcs if word in f[0]
              and 'AgentTracker' in f[0] and len(f[1]) > 2000]
    return pair


def relocs(f):
    rows = c.rows_for(f)
    for r in rows:
        if r['type'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
    return rows


def resolve(objs, owner, sym):
    if sym['st_shndx'] == 'SHN_UNDEF':
        [g] = [g for o in objs for g in o.funcs if g[0] == sym.name]
    else:
        [g] = [g for g in owner.funcs if (g[3], g[4]) == (sym['st_shndx'], sym['st_value'])]
    return g


def helper(t, addr, g):
    n = t.fde[addr] - addr
    body = t.read(addr, n)
    result = dict(symbol=c.demangle([g[0]])[0], source_size=len(g[1]), target_size=n,
                  source_sha256=sha(g[1]), target_sha256=sha(body))
    if len(g[1]) == n:
        q = c.byte_progress.compare(g[1], body, relocs(g))
        result.update({k: q[k] for k in ('raw_equal_bytes', 'non_relocation_bytes',
                                         'non_relocation_difference_offsets', 'relocation_qualified')})
    return result


def data(t, a, obj, f, dest):
    # Verify the complete &str, Expected vtable, empty hash table and TLS accessor.
    for x, size, slot in [(54, 16, 0), (61, 32, 24), (527, 32, 0), (1608, 8, 0)]:
        [(sym, add)] = [(s, d) for off, k, s, d in f[2] if off == x and k == 2]
        i, off, _ = obj.referent(sym, add + 4)
        b = obj.bytes(i)[off:off+size]
        assert b == t.read(dest[x], size)
        k, s, d = obj.relocs[i][off+slot]
        assert k == 1
        dst = t.rel[dest[x]+slot]
        if x in (54, 527):
            content = b'struct AgentTracker with 5 elements' if x == 54 else b'\xff'*16
            assert t.read(dst, len(content)) == content == obj.bytes(s['st_shndx'])[d:d+len(content)]
        elif x == 61:
            assert 'Expected>::fmt' in c.demangle([s.name])[0] and dst == 0x5c4f180
        else:
            assert dst == (0x1879450 if a == V else 0x484e0a0)
        assert dest[553] == dest[527] + 16
    for x, file, line, col in [(2663, b'serde_core/src/de/value.rs', 1096, 17),
                               (2694, b'hashbrown-0.15.2/src/raw/mod.rs', 2489, 9),
                               (2703, b'hashbrown-0.15.2/src/raw/mod.rs', 169, 43)]:
        n, l, k = struct.unpack('<QII', t.read(dest[x]+8, 16))
        assert (l, k) == (line, col) and t.read(t.rel[dest[x]], n).endswith(file)


def compare(t, frames, objs, a, pair):
    obj, f = pair
    b = f[1]
    n = len(b)
    assert frames[a]['end'] == t.fde[a] == a+n
    body = t.read(a, n)
    rows = relocs(f)
    result = c.byte_progress.compare(b, body, rows)
    assert result['relocation_qualified']
    counts, bad, text = c.operand_check(t, obj, f, a)
    assert not bad
    if a == P:
        assert counts['jump-table'] == 5 and all(x.encode() in text for x in FIELDS)
    dest, helpers, got = {}, {}, {}
    for x, k, s, d in f[2]:
        disp = struct.unpack_from('<i', body, x)[0]
        if k == 22:
            assert a != P and x in (480, 1167) and disp == -1104 and d == -4
            assert 'RandomState>::new::KEYS' in c.demangle([s.name])[0]
            damaged = bytearray(body)
            damaged[x-1] ^= 1
            try:
                c.byte_progress.compare(b, damaged, rows)
            except ValueError as exc:
                assert 'Relaxation bytes' in str(exc)
            else:
                raise AssertionError('TLS register corruption accepted')
            dest[x] = disp
            continue
        addr = dest[x] = a+x+4+disp
        assert k in (2, 4, 9)
        if k == 4:
            assert d == -4
            if addr == 0x63f0a50:
                assert s.name == '_Unwind_Resume'
            else:
                g = resolve(objs, obj, s)
                if addr == V:
                    assert g == select(objs, 'visit_seq')[1] and x == 0x1a5a22d - P
                rec = helper(t, addr, g)
                assert helpers.setdefault(hex(addr), rec) == rec
        if k == 9:
            assert d == -4
            if addr == 0x64df508:
                assert s.name == 'memcpy'
            else:
                assert t.rel[addr] in t.fde
                got[hex(addr)] = hex(t.rel[addr])
    if a != P:
        data(t, a, obj, f, dest)
        assert len(helpers) == 14 and all(h.get('relocation_qualified') for h in helpers.values())
    for i in (0, 4, n-5):
        damaged = bytearray(b)
        damaged[i] ^= 1
        assert not c.byte_progress.compare(damaged, body, rows)['relocation_qualified']
    assert a+1 not in t.fde
    for invalid in (b[:-1], b+b'\0'):
        try:
            c.byte_progress.compare(invalid, body, rows)
        except ValueError as exc:
            assert 'extent' in str(exc)
        else:
            raise AssertionError('unequal lengths accepted')
    # Delete an actual call relocation and independently corrupt the target edge.
    call = next(r for r in rows if r['type'] == 4)
    assert not c.byte_progress.compare(b, body, [r for r in rows if r != call])['relocation_qualified']
    at = call['offset']
    damaged = bytearray(body)
    damaged[at] ^= 1
    assert c.byte_progress.compare(b, damaged, rows)['relocation_qualified']
    assert a+at+4+struct.unpack_from('<i', damaged, at)[0] != dest[at]
    if a == P:
        assert len(helpers) == 33
        assert {v for v, h in helpers.items() if not h.get('relocation_qualified')} == {
            '0x1891110', '0x18a1ab0', '0x188bfc0'}
        assert t.read(0x1a5972b, 5) == bytes.fromhex('ba01000000')
        edge(t, P, 0x1a59730, 0x19ccaf0)
    else:
        assert {r['offset'] for r in rows if r['type'] == 22} == {480, 1167}
    eh = unwind(t, obj, f, frames[a])
    result.update(frame=eh, source_sha256=sha(b), target_sha256=sha(body), helpers=helpers,
                  got=got, destinations={str(x):hex(v) for x,v in dest.items()},
                  symbol=c.demangle([f[0]])[0], counts=dict(counts))
    return result


def build(t, frames, root):
    objs = objects(root/'full')
    pairs = {V: select(objs, 'visit_seq'), P: select(objs, 'any_inner')}
    pairs[T] = pairs[V]
    records = {hex(a): compare(t, frames, objs, a, pair) for a, pair in pairs.items()}
    pool, windows = bytearray(), []
    for a in (V, P):
        f = pairs[a][1]
        rec = records[hex(a)]
        windows.append(dict(start=a, end=t.fde[a], component='l1-shared', dependency=None,
                            offset=len(pool), symbol=LABELS[a], body_sha256=sha(f[1]),
                            target_body_sha256=rec['target_sha256'], raw_equal_bytes=rec['raw_equal_bytes'],
                            relocations=relocs(f)))
        pool.extend(f[1])
    control = {}
    for variant, word, n in [('direct', 'visit_seq', 3055), ('wrap', 'any_inner', 14100)]:
        _, f = select(objects(root/variant), word)
        assert len(f[1]) == n
        control[variant] = dict(bytes=n, sha256=sha(f[1]))
        if variant == 'direct':
            assert c.byte_progress.compare(f[1], t.read(0x2f94e10, n), relocs(f))['relocation_qualified']
    return dict(target_sha256=c.SHA, windows=windows, windows_total=2, bytes_total=len(pool),
                raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
                comparisons=records, controls=control), bytes(pool)


def main():
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    t = c.Target()
    imports(t)
    frames = {f['start']:f for f in fde_extents.eh_frame_records(t.raw)[1]}
    for caller, site, dst in [(0x1850600, 0x1851b1a, P), (0x199ce60, 0x199d4b6, P),
                              (P, 0x1a5a22c, V), (0x4a92560, 0x4a9374b, T)]:
        edge(t, caller, site, dst)
        assert site+1+5+int.from_bytes(t.read(site+2, 4),'little',signed=True) != dst
    doc, pool = build(t, frames, Path(sys.argv[1]))
    assert (doc, pool) == build(t, frames, Path(sys.argv[2]))
    print('node115', c.SHA)
    for a, r in doc['comparisons'].items():
        print(a, r['bytes'], 'raw', r['raw_equal_bytes'], 'outside fields', r['non_relocation_bytes'],
              'LSDA', len(r['frame']['lsda_hex'])//2, 'helpers', len(r['helpers']))
        for dst, h in r['helpers'].items():
            if not h.get('relocation_qualified'):
                print('open', dst, h['source_size'], h['target_size'])
    for name, data_bytes in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(data_bytes)
        assert path.read_bytes() == data_bytes
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    main()
