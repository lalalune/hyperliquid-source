"""RE-009 #3910. Compare the slot checkpoint scan without aligning unequal extents."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-checkpoint-rayon'))
from census import (SHA, dyn, frame, frames, function, lookup, md, one, read, require,
                    resume, sha, target, word)
from visitor import compare

VA = 0x3d4a640
# Destination of the encoded reference, object role, dynamic binding if any.
ROLES = {
    0x64df508: ('memcpy', 'memcpy'), 0x64df9f8: ('bcmp', 'bcmp'),
    0x64df498: ('handle_error', 0x141e264), 0x64df480: ('_rjem_malloc', 0x6355830),
    0x64e61a0: ('rocksdb_readoptions_create', 0x5d34c90),
    0x64e5bb8: ('rocksdb_create_iterator', 0x5d34520),
    0x64e5bb0: ('rocksdb_iter_seek', 0x5d34840),
    0x64e50e0: ('rocksdb_iter_next', 0x5d348e0),
    0x64e20a8: ('rocksdb_iter_valid', 0x5d34810),
    0x64e20b0: ('rocksdb_iter_key', 0x5d34900),
    0x64e20b8: ('rocksdb_iter_value', 0x5d34920),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30), 0x64e9698: ('8grow_one', 0x43bc980),
    0x64e50a8: ('rocksdb_iter_destroy', 0x5d347e0),
    0x64e5b88: ('rocksdb_readoptions_destroy', 0x5d34d20),
    0x64df830: ('unwrap_failed', 0x1680c10), 0x64df4c0: ('panic_in_cleanup', 0x1680cab),
    0x64938a8: ('anon.', None), 0x3d48180: ('6decode17h', None),
    0x3d4c090: ('5apply17h', None), 0x3d55df0: ('DBRawIterator', None),
    0x46eccb0: ('ReadOptions', None), 0x63f0a50: ('_Unwind_Resume', None),
}


def instructions(body, count):
    code = list(md.disasm(body, 0))
    require(len(code) == count and sum(i.size for i in code) == len(body), 'decode')
    return code


def fields(src, dst, refs):
    records = []
    bound = {}
    for k, i in enumerate(src):
        off = i.address + i.size - 4
        if off not in refs:
            continue
        sym, kind, add = refs[off]
        j = dst[k + (k >= 180) + (k >= 314)]
        require(i.bytes[-4:] == bytes(4) and i.bytes[:-4] == j.bytes[:-4] and
                add == -4, 'reference bytes')
        dest = VA + j.address + j.size + word(j.bytes, j.size-4)
        role, child = ROLES[dest]
        require(role in sym and bound.setdefault(sym, dest) == dest, 'role')
        if child is not None:
            binding = 'glob' if isinstance(child, str) else 'relative'
            require(kind == 9 and dyn[dest] == (binding, child), 'dynamic')
        elif dest == 0x64938a8:
            require(i.mnemonic == 'lea' and kind == 2 and
                    read(dest+16, 8) == bytes.fromhex('6d00000033000000'), 'Location')
        else:
            require(i.bytes[0] == 232 and kind == 4, 'direct')
        records.append([off, sym.split('.llvm.')[0], kind, add, hex(VA+j.address), hex(dest)])
    require(len(records) == len(refs) == 34 and set(bound.values()) == ROLES.keys(), 'coverage')
    return records


def differences(src, dst, refs):
    """Check every instruction outside the explicitly retained differing blocks."""
    # Source and target index intervals. Include reordered instructions and padding.
    blocks = [(73,77,73,77), (134,140,134,140), (145,147,145,147),
              (180,181,180,182), (191,192,192,193), (207,208,208,209),
              (314,314,315,316)]
    changes = []
    def show(group):
        return [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in group]
    def check(a, b):
        for i, j in zip(a, b, strict=True):
            if i.address+i.size-4 in refs:
                continue
            if i.mnemonic.startswith('j'):
                require(i.mnemonic == j.mnemonic and i.size == j.size, 'branch form')
            else:
                require(i.bytes == j.bytes, 'instruction '+hex(i.address))
    x = y = 0
    for a,b,c,d in blocks:
        check(src[x:a], dst[y:c])
        changes.append(dict(source=show(src[a:b]), target=show(dst[c:d])))
        x, y = b, d
    check(src[x:], dst[y:])
    return changes


def validate(body, target_code, refs):
    src = instructions(body, 332)
    operands = fields(src, target_code, refs)
    delta = differences(src, target_code, refs)
    return operands, delta


def inspect(code, native):
    starts = {i.address for i in code}
    branches = []
    for i in code:
        if i.mnemonic.startswith('j'):
            dest = int(i.op_str, 16)
            require(dest in starts, 'branch boundary')
            branches.append([i.address, i.mnemonic, dest])
    indirect = [i.op_str for i in code if i.mnemonic == 'call' and
                'rip' not in i.op_str and not i.op_str.startswith('0x')]
    require(indirect == ['qword ptr [rax]'] + ['rbx']*4, 'indirect calls')
    require([i.address for i in code if i.mnemonic == 'paddw'] == [0x466, 0x5a6], 'lanes')
    require([i.op_str for i in code if i.mnemonic == 'sub' and i.op_str.startswith('rsp,')]
            == ['rsp, 0x1000', 'rsp, 0x1000', 'rsp, 0x118'], 'frame allocation')
    require(len(branches) == 28 + native, 'branch count')
    return branches


def regions(table, code, size):
    # The two observed action tables have a one-byte length and ULEB128 call sites.
    require(table[:2] == b'\xff\x9b' and table[3] == 1 and table[4] < 128 and
            table[2]+3 <= len(table), 'LSDA header')
    cursor, end = 5, 5+table[4]
    def field():
        nonlocal cursor
        value = 0
        for shift in range(0, 35, 7):
            require(cursor < end, 'short ULEB')
            byte = table[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('oversized ULEB')
    by_pc = {i.address:i for i in code}
    records = []
    while cursor < end:
        start, length, pad, action = [field() for _ in range(4)]
        require(start in by_pc and (start+length in by_pc or start+length == size)
                and pad in by_pc and length > 0, 'call site')
        effective = pad
        if by_pc[pad].mnemonic == 'jmp':
            effective = int(by_pc[pad].op_str, 16)
        pcs = [i.address for i in code if start <= i.address < start+length and i.mnemonic == 'call']
        records.append([start, length, pad, action, effective, pcs])
    require(table[end:end+2] == b'\x7f\0', 'action')
    return records


def analyze(folder):
    name, eh = lookup(folder, '10checkpoint17h', True)
    raw, refs, sf, sl = function(folder, name)
    tf, body = target(VA)
    require(len(raw) == word(sf, 12) == 1698 and len(body) == 1700, 'extents')
    caller = read(0x3c282b4, 16)
    require(caller[:5] == bytes.fromhex('ba40420f00') and caller[11] == 232 and
            0x3c282c4 + word(caller, 12) == VA and resume == 0x63f0a50, 'caller')
    s, t = instructions(raw, 332), instructions(body, 334)
    reloc, diff = validate(raw, t, refs)
    sb, tb = inspect(s, False), inspect(t, True)
    require(tb[-4] == [0x655, 'jmp', 0x659] and tb[-3] == [0x657, 'jmp', 0x659], 'pads')
    # All common edges. Only the decode success, growth join and cleanup blocks move.
    moved = {0x2c3:0x2c4, 0x315:0x314, 0x657:0x659, 0x679:0x67b, 0x694:0x696}
    for (_, op, dest), (_, target_op, goal) in zip(sb, tb[:-4]+tb[-3:], strict=True):
        require(op == target_op and moved.get(dest, dest) == goal, 'branch endpoint')
    f = frames[VA]
    addr = f+17+word(tf, 17)
    tl = read(addr, 64)
    cie = f+4-word(tf, 4)
    tc = read(cie, 4+word(read(cie, 4), 0))
    pos = eh.index(sf)
    oc = frame(eh, pos+4-word(sf, 4))
    require(dyn[cie+19+word(tc, 19)] == ('relative', 0x5cad7b0) and
            tc[:19]+bytes(4)+tc[23:] == oc and tf[16] == sf[16] == 4 and
            sf[21:] == tf[21:] and len(sl) == 60, 'CFI')
    sr, tr = regions(sl, s, len(raw)), regions(tl, t, len(body))
    require(len(sr) == 8 and len(tr) == 9 and
            [one(r[4] for r in sr if pc in r[5]) for pc in (0x39b,0x4df)] == [0x657]*2 and
            [one(r[4] for r in tr if pc in r[5]) for pc in (0x39d,0x4df)] == [0x659]*2, 'cleanup')
    for changed in [sl[1:], tl[1:], sl[:8], tl[:8]]:
        try:
            regions(changed, s, len(raw))
        except (ValueError, IndexError):
            continue
        raise ValueError('damaged LSDA accepted')
    print(hex(VA), len(raw), 'vs', len(body), 'branches', len(sb), len(tb),
          'RELA', len(reloc), 'CFI equal, LSDA regions', len(sr), len(tr))
    # Compare three relocation-free subranges only. Never fit the object to the target.
    spans = []
    for a,b,n in [(0x3d5,0x3d2,0x421-0x3d2), (0x430,0x430,0x491-0x430),
                  (0x519,0x519,0x5d1-0x519)]:
        require(not any(a-3 <= k < a+n for k in refs), 'reference in arithmetic')
        expected = body[b:b+n]
        candidate = raw[a:a+n]
        require(candidate == expected and len(expected) == n, 'arithmetic')
        require(candidate[:-1] != expected and body[b+1:b+n+1] != candidate, 'boundary')
        for offset in range(n):
            bad = bytearray(candidate)
            bad[offset] ^= 1
            require(bad != expected, 'flip')
        print('exact', hex(a), hex(VA+b), hex(VA+b+n), n)
        spans.append([a, hex(VA+b), n, sha(candidate)])
    for bad in [raw[:-1], raw[1:], bytes([raw[0]^1])+raw[1:]]:
        try:
            validate(bad, t, refs)
        except (ValueError, KeyError):
            continue
        raise ValueError('bad boundary or entry accepted')
    corrupt = bytearray(raw)
    corrupt[min(refs)] = 1
    try:
        fields(instructions(corrupt,332), t, refs)
    except ValueError as exc:
        require(str(exc) == 'reference bytes', 'wrong rejection')
    else:
        raise ValueError('accepted modified operand')
    decoder, _ = lookup(folder, '6decode17h', True)
    fold, _ = lookup(folder, '5apply17h', True)
    require(refs[0x274][0] == '.text.'+decoder and
            refs[0x39c][0] == refs[0x4e0][0] == '.text.'+fold, 'local bindings')
    fb, fr, _, _ = function(folder, fold)
    _, ft = target(0x3d4c090)
    require(len(fb) == 586 and len(ft) == 639 and len(fr) == 7, 'fold control')
    print('same object fold', len(fb), 'vs', len(ft))
    dr, _, db = compare(folder, decoder, 0x3d48180, 417)
    require(len(dr) == 15, 'decoder references')
    return dict(target_sha256=SHA, caller=caller.hex(), start=hex(VA), end=hex(VA+len(body)),
                symbol=name, source=raw.hex(), source_sha256=sha(raw), target=body.hex(),
                body_sha256=sha(body), fields=reloc, differences=diff, exact=spans, source_branches=sb,
                target_branches=tb, cie=hex(cie), target_cie=tc.hex(), source_cie=oc.hex(),
                fde=hex(f), target_fde=tf.hex(), source_fde=sf.hex(), lsda=hex(addr),
                target_table=tl.hex(), source_table=sl.hex(), target_regions=tr, source_regions=sr,
                decoder=dict(symbol=decoder, raw=db.hex(), refs=dr),
                fold=dict(symbol=fold, raw=fb.hex(), refs=fr, target_sha256=sha(ft)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    record = (json.dumps(analyze(args.build/'body'), indent=2, sort_keys=True)+'\n').encode()
    output = HERE/'comparison.json'
    if args.write:
        output.write_bytes(record)
    require(output.read_bytes() == record, 'record changed')
    print('PASS controls. No registration.', sha(record))
