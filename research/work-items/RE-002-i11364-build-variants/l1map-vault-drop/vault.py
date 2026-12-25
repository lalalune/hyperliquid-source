"""Compare both Vault drop edges to one Rust object, retaining scheduling differences."""
from pathlib import Path
import sys
import capstone

P = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(P/'l1map-drop-twins'), str(P/'l1map-btree-locations')]
from twins import u, header, OUT, pc, digest
from compare import location


def dis(code):
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    ins = list(engine.disasm(code, 0))
    assert sum(i.size for i in ins) == len(code)
    return ins


def run():
    t = u.load_target()
    print(u.SHA256)
    parents = {0x2782480: 0x247c0f0, 0x5b242d0: 0x524fc70}
    header(t, set(parents.values()))
    path, = OUT.glob('*.alt_state_decode-*.alt_state_decode.*-cgu.10.rcgu.o.rcgu.o')
    o = u.Object(path.read_bytes())
    (names, s, x, n), = [row for row in o.functions() if row[3] == 849
                         and any('VaultUserState' in name for name in row[0])]
    b, fields = o.body(s, x, n)
    assert fields == tuple((r, 4) for r in (51, 694, 785, 828, 835, 841))
    h = o.frame(s, x)
    i, pos, end, (cie, _), _ = o._sites[s, x]
    print('object', path.name, digest(path.read_bytes()), names, s, x, n)
    print('raw', b.hex(), cie.hex(), o.section(i)[pos:end].hex(), h['lsda'].hex())
    bodies = []
    for parent, a in parents.items():
        caller = t.body(parent, 270)
        assert caller[68] == 0xe8 and pc(caller, parent, 69) == a
        print('caller', hex(parent+68), caller[68:73].hex(), t.frame(parent)['sites'])
        f = t.frame(a)
        assert not u.differences(h, f) and f['range'] == n
        c = t.body(a, n)
        bodies.append(c)
        print('target', hex(a), c.hex(), hex(f['cie_va']), t._record_bytes(f['cie_va']).hex(),
              hex(f['fde']), t._record_bytes(f['fde']).hex(), hex(f['lsda_va']), f['lsda'].hex())
        assert f['sites'] == [(0, 832, 0, 0), (832, 13, 847, 0)]
        assert c[847:] == b'\x0f\x0b'
        assert 'lsda' in u.differences(dict(h, lsda=h['lsda'][:-1]), f)
        for r, w in fields:
            kind, sym, add = o.relocations(s)[x+r]
            dest = pc(c, a, r)
            print('operand', r, kind, o.symbol(sym), hex(dest), t.slots[dest])
            assert add == -4
            if r == 835:
                assert kind == 2 and location(t, dest, o, sym) == 600
                assert t.slots[dest] == '0x43a956'
            else:
                assert kind == 9
                if r == 841:
                    assert o.symbol(sym).endswith('13unwrap_failed')
                    assert (dest, t.slots[dest]) == (0x64df830, '0x1680c10')
                else:
                    assert o.symbol(sym) == '_rjem_sdallocx'
                    assert (dest, t.slots[dest]) == (0x64df4a0, '0x635de30')
        assert not u.same_code(b, fields, c)
        diff = [j for j in range(n) if b[j] != c[j]
                and not any(r <= j < r+w for r, w in fields)]
        print('nonfield differences', diff)
        assert len(diff) == 14
        for code, pair in [(b, ['eax, 0', 'rdi, rbx']), (c, ['rdi, rbx', 'eax, 0'])]:
            ins = dis(code)
            for start in (67, 500):
                seq = [i for i in ins if start <= i.address < start+8]
                assert [i.mnemonic for i in seq] == ['mov', 'mov']
                assert [i.op_str for i in seq] == pair
                print('schedule', start, code[start:start+8].hex(), pair)
                assert all(not start < i.operands[0].imm < start+8
                           for i in ins if i.group(capstone.CS_GRP_JUMP)
                           and i.operands[0].type == capstone.CS_OP_IMM)
            assert all(any(start <= j < start+8 for start in (67, 500)) for j in diff)
        print('transfers', [(i.address, i.mnemonic, i.op_str) for i in dis(c)
                            if i.mnemonic in ('call', 'jmp')])
    assert u.same_code(bodies[0], fields, bodies[1])
    assert not u.same_code(bodies[0], fields, bodies[1][:-1])

    matches = []
    for path in sorted(Path('work/i11364/peer').glob('x*/release/deps/*.hl_rsc_b_l2_lib-*rcgu.o.rcgu.o')):
        peer = u.Object(path.read_bytes())
        for names, sec, off, size in peer.functions():
            if size == n and u.same_code(*peer.body(sec, off, n), bodies[0]):
                matches.append((path, peer, names, sec, off))
    (path, peer, names, sec, off), = matches
    raw, mask = peer.body(sec, off, n)
    assert mask == fields
    frame = peer.frame(sec, off)
    i, pos, end, (cie, _), _ = peer._sites[sec, off]
    print('peer', path.name, digest(path.read_bytes()), names, sec, off)
    print('raw', raw.hex(), cie.hex(), peer.section(i)[pos:end].hex(), frame['lsda'].hex())
    for a, code in zip(parents.values(), bodies):
        assert u.same_code(raw, mask, code) and not u.differences(frame, t.frame(a))
        for r, width in mask:
            k, y, d = peer.relocations(sec)[off+r]
            kind, sym, add = o.relocations(s)[x+r]
            assert (k, d) == (kind, add)
            if r == 835:
                assert location(t, pc(code, a, r), peer, y) == 600
            else:
                assert peer.symbol(y) == o.symbol(sym)
            altered = code[:r] + bytes([code[r]^1]) + code[r+1:]
            assert u.same_code(raw, mask, altered) and pc(altered, a, r) != pc(code, a, r)
        for j in range(n):
            if all(not r <= j < r+w for r, w in mask):
                assert not u.same_code(raw, mask, code[:j]+bytes([code[j]^1])+code[j+1:])
        print('peer equal', hex(a), '825 mutations rejected, six displacement changes detected')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    run()
