"""RE-005 #3912. Static replay of SpotDeployAction variant byte readers."""
import argparse
import struct
import importlib.util
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
spec = importlib.util.spec_from_file_location("decoder", PACKETS / "RE-010-alt-action-deserializers/rebuild.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
base = runpy.run_path(str(PACKETS / "RE-005-i3912-multisig-owned-rmp/check.py"))
U, D, OBJ = (base[k] for k in ("U", "D", "OBJ"))
image = R.Image(R.NODE.read_bytes())
frames = U.Frames(D.read_target(D.NODE.read_bytes()))


# size, FDE, table, error helper, target caller, call sites, compiled caller size
CASES = {
    0x3B50BC0: (2816, 0x123A21C, 0x7ADA24, 0x45A8FE0, 0x3B2DB30, [0x3B2DBCC, 0x3B2DBED], 52003),
    0x3B516C0: (2833, 0x123A31C, 0x7ADA74, 0x2F7FEF0, 0x3B3A5A0, [0x3B3A61D, 0x3B3A638], 61621),
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def collect(folder):
    functions = R.read_objects(folder)
    accepted, details = {}, {}
    for a, (size, _, _, err, _, _, parent_size) in CASES.items():
        name, b, fields = next(row for row in functions if len(row[1]) == size and 'SpotDeployAction' in row[0])
        accepted[a] = ((name, b, fields), 'literals')
        (_, raw, _, cie, cfi, lsda), = [
            z for path in folder.glob('*.rcgu.o') if path.read_bytes()[:4] == b'\x7fELF'
            for z in U.object_frames(OBJ.Object(path.read_bytes()), {size}) if z[0] == name]
        assert raw == b
        helper, = [v for _, (k, v) in fields if k == 'symbol' and 'unknown_variant' in v]
        h, = [row for row in functions if row[0] == helper]
        parents = [(s, len(x), [q['offset'] for q, (_, v) in ops if v == name])
                   for s, x, ops in functions if any(v == name for _, (_, v) in ops)]
        (parent, length, offsets), = parents
        assert length == parent_size and 'SpotDeployAction' in parent and 'visit_enum' in parent
        aux, data = R.records(image, {err: (h, a)}, b'')
        details[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(),
                               target=R.digest(image.body(a)), parent_offsets=offsets,
                               result=R.compare(b, image.body(a), [r for r, _ in fields]),
                               helper=aux[0], helper_bytes=data.hex())
    records, blob = R.records(image, accepted, b'')
    return dict(R.pack(records), details=details), blob


def paths(t, table, names):
    # Follow both sides of every byte test. Require a complete equality
    # constraint on each input byte before accepting a success store.
    assert t[7:17].hex() == '488d42f94883f8130f87'
    fail = 21 + struct.unpack_from('<i', t, 17)[0]
    assert fail == 2703 and t[21:24].hex() == '488d0d'
    assert t[28:37].hex() == '486304814801c8ffe0'
    code = {i.address: i for i in md.disasm(t[37:fail], 37)}
    pending = [(pc, n, {}, set()) for n, pc in enumerate(table, 7)]
    found = {}
    while pending:
        pc, n, fixed, excluded = pending.pop()
        if pc == fail:
            continue
        ins = code[pc]
        if ins.mnemonic == 'mov':
            assert t[pc:pc+3] == b'\x66\xc7\x07' and t[pc+3] == (0 if len(t) == 2816 else 9)
            assert t[pc+5:pc+13].hex() == ('4883c4185b415ec3' if len(t) == 2816 else '4883c4385b415ec3')
            tag = t[pc+4]
            assert tag not in found and len(fixed) == n
            found[tag] = bytes(fixed[j] for j in range(n))
            continue
        if ins.mnemonic == 'movzx':
            assert bytes(ins.bytes).hex() == '0fb606'
            ins = code[pc+ins.size]
        assert ins.mnemonic == 'cmp'
        lhs, rhs = ins.operands
        assert rhs.type == capstone.CS_OP_IMM
        if lhs.type == capstone.CS_OP_REG:
            assert ins.reg_name(lhs.reg) == 'eax'
            at = 0
        else:
            assert lhs.size == 1 and ins.reg_name(lhs.mem.base) == 'rsi' and not lhs.mem.index
            at = lhs.mem.disp
        assert 0 <= at < n and at not in fixed and (at, rhs.imm) not in excluded
        branch = code[ins.address+ins.size]
        assert branch.mnemonic in ('je', 'jne')
        yes, no = branch.operands[0].imm, branch.address+branch.size
        if branch.mnemonic == 'jne':
            yes, no = no, yes
        pending.append((yes, n, {**fixed, at: rhs.imm}, excluded))
        pending.append((no, n, fixed, excluded | {(at, rhs.imm)}))
    assert len(found) == len(names) == 16
    assert [found[i].hex() for i in range(16)] == names
    assert {i + 7 for i, v in enumerate(table) if v != fail} == set(map(len, found.values()))
    return [found[i].decode() for i in range(16)]


def check(doc, blob):
    records = R.unpack(doc)
    assert doc['target_sha256'] == R.SHA and [r['start'] for r in records] == list(CASES)
    assert not R.reused(records) and len(blob) == 5649
    print(R.SHA, R.measure(image, records, blob))
    for rec in records:
        a = rec['start']
        size, fde, jt, err, parent, sites, plen = CASES[a]
        row, fr = doc['details'][hex(a)], frames.get(a)
        assert fr['fde'] == fde and fr['size'] == size
        assert 'SpotDeployAction' in rec['symbol'] and rec['symbol'].endswith('11visit_bytes')
        b = blob[rec['source_offset']:][:size]
        t = image.body(a)
        assert R.digest(t) == row['target']
        assert U.compare(fr, frames.read, *(bytes.fromhex(row[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
        rel = rec['relocations']
        assert all(q['width'] == 4 and q['addend'] == -4 for q in rel)
        assert [q['kind'] for q in rel] == [2, 9, 2, 4, 9, 9, 4]
        assert [image.operand(a, q['offset']) for q in rel] == [
            jt, 0x64DF640, 0x6472F28, err, 0x64DF4A0, 0x64DF4A0, 0x63F0A50]
        assert image.pointers[0x64DF640] == 0x141CA00 and image.pointers[0x64DF4A0] == 0x635DE30
        refs = rec['refers']
        for (k, v), token in zip(refs, ('table', 'from_utf8_lossy', 'strings', 'unknown_variant',
                                        '_rjem_sdallocx', '_rjem_sdallocx', '_Unwind_Resume'), strict=True):
            assert (token in v if k == 'symbol' else k == token)
        table, names = refs[0][1], refs[2][1]
        assert len(table) == 20
        print(hex(a), paths(t, table, names))
        helper = row['helper']
        assert helper['start'] == err and helper['symbol'] == refs[3][1]
        x = bytes.fromhex(row['helper_bytes'])
        assert helper['basis'] == a and R.digest(x) == helper['source_body_sha256']
        assert R.compare(x, image.body(err), helper['relocations'])['relocation_qualified']
        data = [R.refers(image, err, q['offset'], ref)
                for q, ref in zip(helper['relocations'], helper['refers'], strict=True)]
        assert data.count(True) == 2 and False not in data
        print('error helper', hex(err), len(x), 'bytes qualified, two format literals')
        assert all(parent <= site < image.ends[parent]-4 and image.at(site, 1) == b'\xe8'
                   and image.operand(site, 1) == a for site in sites)
        assert plen != len(image.body(parent)) and len(row['parent_offsets']) == 2
        print('parent', hex(parent), plen, 'vs', len(image.body(parent)), 'calls', list(map(hex, sites)))
        m = R.compare(b, t, rel)
        assert row['result'] == m and m['non_relocation_bytes'] == size-28
        print('raw', sum(x == y for x, y in zip(b, t)), 'of', size, 'fixed', size-28,
              'FDE', hex(fde), 'LSDA bytes', len(row['lsda'])//2)
        assert not R.refers(image, a, 24, ('table', [table[0]+1]+table[1:]))
        assert not R.refers(image, a, 2728, ('strings', [names[1], names[0]]+names[2:]))
        assert not U.same_text(b[:-1], bytes(size), t)
        for i in (0, 14, 39, 2703, size-6):
            bad = bytearray(b)
            bad[i] ^= 1
            assert not R.compare(bad, t, rel)['relocation_qualified']
        print('extent, guard, key, cleanup, table and name controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-spot-variant-bytes-"
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (2, 5649)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, metavar="BUILD")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
