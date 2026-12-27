"""RE-001 #3906. Compare all distinct vote row instances, including cleanup edges."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import bisect
import json
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-008-alt-vote-trackers'
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-precompile-map-27fb8e0'))
from replay import c, edge, fde_extents, sha, unwind
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-untriggered-map-27ffea0'))
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
from compare import imports, RESUME
from levels import lea

EXPECTED_OFFLINE_LOG_EXACT = ['bodies.bin: OK', 'census.json: OK', 'harness/b/Cargo.toml: OK', 'harness/b/src/main.rs: OK', 'harness/Cargo.lock: OK', 'harness/Cargo.toml: OK', 'harness/l/Cargo.toml: OK', 'harness/l/src/lib.rs: OK', 'harness/u/Cargo.toml: OK', 'harness/u/src/lib.rs: OK', 'offline.log: OK', 'plan.json: OK', 'README.md: OK', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', '3.12.3 pyelftools 0.33', 'verified 1195 windows 1393490 bytes 1310033 raw-equal', 'node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 5.0.7', '0x1b76a80 0x1b76bb5 calls 0x278a360', '0x1b76a80 0x1b76c63 calls 0x27d25c0', '0x1b76a80 0x1b76f78 calls 0x27de2f0', '0x278a360 0x278a476 calls 0x1a62250', '0x278a360 0x278a4aa calls 0x1b5f110', '0x278a360 0x278a612 calls 0x2da0390', '0x27d25c0 0x27d26c5 calls 0x190b2c0', '0x27d25c0 0x27d283e calls 0x2da0390', '0x27de2f0 0x27de559 calls 0x2da0390', '0x190b2c0 0x190b487 calls 0x1a62250', '0x190b2c0 0x190b68a calls 0x1b5f110', "0x1a62250 0x1a638cd 0x641d080 0x5c8d99 b'struct UserAndNonce with 2 elements'", "0x1b5f110 0x1b602ba 0x641f8b0 0x5cd00e b'struct UniqueKeyState with 2 elements'", "0x1a63c5f 0x5c8d98 b'u'", "0x1a63c68 0x5c8992 b'n'", "0x1b6068c 0x5cbd30 b'vts'", "0x1b60755 0x5cbd2d b'qst'", '0x1a6bdc0 0x1a6bef5 calls 0x27bd5e0', '0x1a6bdc0 0x1a6bfa3 calls 0x2803180', '0x1a6bdc0 0x1a6c2b8 calls 0x27dc4a0', '0x27bd5e0 0x27bd6d5 calls 0x1adafa0', '0x27bd5e0 0x27bd6ef calls 0x1c2a830', '0x2803180 0x2803261 calls 0x1924490', '0x1924490 0x192465e calls 0x1adafa0', '0x1924490 0x1924683 calls 0x1c2a830', '0x2803180 0x280333f calls 0x2da8cc0', '0x27dc4a0 0x27dc67e calls 0x2da8cc0', '0x1c2a830 0x1c2aa3a calls 0x1b07aa0', '0x1c2a830 0x1c2ab0e calls 0x1b39270', '0x1b07aa0 0x1b07bd5 calls 0x27c8a90', '0x1b07aa0 0x1b07c83 calls 0x27ebcd0', '0x1b07aa0 0x1b07f98 calls 0x27e3610', '0x1b39270 0x1b393a5 calls 0x279ec10', '0x279ec10 0x279ed07 calls 0x17bf4a0', '0x279ec10 0x279ed4f calls 0x17db330', '0x17bf4a0 0x17bf50d calls 0x1a03ff0', '0x17bf4a0 0x17bf7bf calls 0x17f9100', "0x1c2af04 0x641f830 0x5ccdce b'struct ValueState with 2 elements'", "0x17db5f0 0x641cec0 0x457e80 b'tuple struct Time with 1 element'", '0x17bf4f5 mov [rsp+0x50], 20', '0x17bf7a4 mov [rsp+0x50], 20', 'NoVoter at 0x5f6f21 hex/bytes method 0x26a1990', "0x27c80c0 0x27c8467 calls ['0x1a3c780', '0x1a3c8b5'] LSDA 68 equal helper sites 6* 4 4", "0x27c8a90 0x27c8c42 calls ['0x1b07aa0', '0x1b07bd5'] LSDA 24 equal helper sites 3*", "0x27ca670 0x27caaee calls ['0x1aa8600', '0x1aa8735'] LSDA 68 equal helper sites 3*", "0x27ced00 0x27cf035 calls ['0x1a01950', '0x1a01b33'] LSDA 60 equal helper sites 4* 4", "0x27cf840 0x27cfb67 calls ['0x1c41b90', '0x1c41d73'] LSDA 68 equal helper sites 4* 4 4", "0x27cfb70 0x27cff16 calls ['0x19861b0', '0x1986393'] LSDA 60 equal helper sites 4* 3", "0x27cff20 0x27d030b calls ['0x1c41370', '0x1c41553'] LSDA 68 equal helper sites 3* 3", "0x27d25c0 0x27d2966 calls ['0x1b76a80', '0x1b76c63'] LSDA 60 equal helper sites 3* 6", "0x27d39b0 0x27d3cde calls ['0x1b7fe50', '0x1b80348'] LSDA 36 equal helper sites 3*", "0x27d44a0 0x27d4745 calls ['0x1a53340', '0x1a53523'] LSDA 60 equal helper sites 6*", "0x27d5560 0x27d57c8 calls ['0x1a06ad0', '0x1a06fc8'] LSDA 32 equal helper sites 3*", "0x27d6030 0x27d62ec calls ['0x1a53340', '0x1a53838'] LSDA 76 equal helper sites 6*", "0x27d8490 0x27d86d4 calls ['0x1a06ad0', '0x1a06cb3'] LSDA 16 equal helper sites 3*", "0x27d92b0 0x27d95d7 calls ['0x1a3c780', '0x1a3c963'] LSDA 68 equal helper sites 5* 4 4", "0x27da000 0x27da349 calls ['0x1a3c780', '0x1a3cc78'] LSDA 80 equal helper sites 5* 4 4", "0x27da350 0x27da670 calls ['0x1a66130', '0x1a66628'] LSDA 36 equal helper sites 3* 3", "0x27dc4a0 0x27dc7e9 calls ['0x1a6bdc0', '0x1a6c2b8'] LSDA 80 equal helper sites 4* 5 4", "0x27dcf10 0x27dd245 calls ['0x1a517b0', '0x1a51993'] LSDA 60 equal helper sites 4* 4", "0x27de2f0 0x27de677 calls ['0x1b76a80', '0x1b76f78'] LSDA 76 equal helper sites 4* 6", "0x27e1660 0x27e18c4 calls ['0x1af3350', '0x1af3848'] LSDA 32 equal helper sites 3*", "0x27e3610 0x27e37e8 calls ['0x1b07aa0', '0x1b07f98'] LSDA 36 equal helper sites 3*", "0x27e37f0 0x27e3bbd calls ['0x1aa8600', '0x1aa8af8'] LSDA 80 equal helper sites 4* 4", "0x27e56e0 0x27e5893 calls ['0x1a49440', '0x1a49938'] LSDA 32 equal helper sites 3*", "0x27e58a0 0x27e5bc0 calls ['0x193d050', '0x193d548'] LSDA 36 equal helper sites 3* 3", "0x27e7700 0x27e7aeb calls ['0x19e18f0', '0x19e1ad3'] LSDA 68 equal helper sites 4*", "0x27e7af0 0x27e7e4b calls ['0x1af3350', '0x1af3533'] LSDA 20 equal helper sites 3*", "0x27e7e50 0x27e81ec calls ['0x1c02220', '0x1c02403'] LSDA 60 equal helper sites 5*", "0x27ea960 0x27ead2d calls ['0x1c41370', '0x1c41868'] LSDA 80 equal helper sites 4* 4", "0x27eb7a0 0x27eba08 calls ['0x1ab4790', '0x1ab4c88'] LSDA 32 equal helper sites 3*", "0x27ebcd0 0x27ebe6c calls ['0x1b07aa0', '0x1b07c83'] LSDA 24 equal helper sites 3*", "0x27eca50 0x27ecdd7 calls ['0x19861b0', '0x19866a8'] LSDA 76 equal helper sites 5* 4", "0x27ee210 0x27ee59e calls ['0x1b7fe50', '0x1b80033'] LSDA 20 equal helper sites 3*", "0x27ee5a0 0x27ee908 calls ['0x193d050', '0x193d233'] LSDA 20 equal helper sites 3* 2", "0x27ef140 0x27ef52b calls ['0x1c02a40', '0x1c02c23'] LSDA 68 equal helper sites 3* 3", "0x27ef6a0 0x27ef9e9 calls ['0x1b3df10', '0x1b3e408'] LSDA 80 equal helper sites 4* 4 4", "0x27f0790 0x27f09f4 calls ['0x18c7950', '0x18c7e48'] LSDA 32 equal helper sites 3*", "0x27f31a0 0x27f3445 calls ['0x19d29a0', '0x19d2b83'] LSDA 60 equal helper sites 6*", "0x27f6000 0x27f6420 calls ['0x18f8ec0', '0x18f93b8'] LSDA 40 equal helper sites 6*", "0x27f71e0 0x27f75ad calls ['0x19e18f0', '0x19e1de8'] LSDA 80 equal helper sites 4*", "0x27f9e70 0x27fa0b4 calls ['0x1ab4790', '0x1ab4973'] LSDA 16 equal helper sites 2*", "0x27fbbe0 0x27fbf29 calls ['0x1c41b90', '0x1c42088'] LSDA 80 equal helper sites 4* 4 4", "0x27fd570 0x27fd96b calls ['0x18f8ec0', '0x18f90a3'] LSDA 28 equal helper sites 6*", "0x27ff700 0x27ffacd calls ['0x194e2a0', '0x194e798'] LSDA 80 equal helper sites 4* 4", "0x2802110 0x28023cc calls ['0x19d29a0', '0x19d2e98'] LSDA 76 equal helper sites 6*", "0x2802e20 0x280317b calls ['0x18c7950', '0x18c7b33'] LSDA 20 equal helper sites 2*", "0x2803180 0x28034a7 calls ['0x1a6bdc0', '0x1a6bfa3'] LSDA 68 equal helper sites 4* 5 4", "0x2805f60 0x28062df calls ['0x1c02220', '0x1c02718'] LSDA 76 equal helper sites 6*", "0x2806aa0 0x2806dc6 calls ['0x1a517b0', '0x1a51ca8'] LSDA 76 equal helper sites 4* 4", "0x2808ae0 0x2808ecb calls ['0x1aa8600', '0x1aa87e3'] LSDA 68 equal helper sites 4* 3", "0x280a8d0 0x280ac9d calls ['0x1c02a40', '0x1c02f38'] LSDA 80 equal helper sites 4* 4", "0x280b3a0 0x280b78b calls ['0x194e2a0', '0x194e483'] LSDA 68 equal helper sites 3* 4", "0x280cc80 0x280cf25 calls ['0x1980920', '0x1980e18'] LSDA 76 equal helper sites 6*", "0x2814180 0x2814483 calls ['0x1bbc500', '0x1bbc9f8'] LSDA 76 equal helper sites 6*", "0x2814ea0 0x2815127 calls ['0x1980920', '0x1980b03'] LSDA 60 equal helper sites 6*", "0x2815130 0x2815370 calls ['0x1a2d660', '0x1a2db58'] LSDA 32 equal helper sites 3*", "0x2816200 0x281640c calls ['0x1a2d660', '0x1a2d843'] LSDA 16 equal helper sites 3*", '0x27d25c0 UserNonce gains 0x190b2c0 0x2325700 0x277c050 builder still open', '0x27de2f0 UserNonce gains 0x2325700 0x277c050 builder still open', '0x27dc4a0 only Time model matches pair cleanup 0x277a9b0', '0x2803180 only Time model matches pair cleanup 0x277a9b0', "totals {'bytes': 44998, 'raw': 41567, 'outside': 41510, 'fields': 872, 'lsda': 3068, 'candidates': 90, 'calls': 56} distinct sources 35", "unique helper address/symbol pairs {'qualified': 145, 'length': 97, 'code': 8}", 'rejected both text shifts, one code flip and LSDA shift per FDE, every field redirect', 'comparison.json 524663374a19eccc8215931464ae080a07d945148952132613b8bf07da12953f', 'verified 1195 windows 1393490 bytes 1310033 raw-equal', 'Both replays agree.']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


LO, HI = 0x27c7750, 0x28182e0
FIXED = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
         0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0}
LITERALS = {0x5f7454: b'duplicate key', 0x5f6f21: b'NoVoter', 0x5ff785: b'AbciDigest'}


def i32(data, off):
    return struct.unpack_from('<i', data, off)[0]


def callers(t, starts):
    # Scan .text for a rel32 candidate, then check the instruction boundary
    # by decoding from the containing FDE. Only direct calls are witnesses.
    text, offset, size, _ = t.sec['.text']
    result = defaultdict(list)
    ordered = sorted(t.fde)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for m in re.finditer(b'\xe8', t.raw[offset:offset+size-4]):
        site = text + m.start()
        dst = site + 5 + i32(t.raw, offset+m.start()+1)
        if dst not in starts:
            continue
        a = ordered[bisect.bisect_right(ordered, site)-1]
        if t.fde[a] >= site+5 and any(p == site and n == 5 and op == 'call'
                                     for p, n, op, _ in decoder.disasm_lite(t.read(a, site+5-a), a)):
            edge(t, a, site, dst)
            result[dst].append([hex(a), hex(site)])
    return result


def check_cie(t, o, f, frame):
    [(sec, pos)] = [(i, x) for i, s in enumerate(o.sections) if s.name == '.eh_frame'
                    for x, (k, sym, add) in o.relocs[i].items()
                    if k == 2 and sym['st_shndx'] == f[3] and add == f[4]]
    data = o.bytes(sec)
    start = pos-4-i32(data, pos-4)
    src = data[start:start+4+i32(data, start)]
    addr = frame['cie']
    dst = t.read(addr, len(src))
    k, sym, add = o.relocs[sec][start+19]
    assert (k, sym.name, add) == (2, 'DW.ref.rust_eh_personality', 0)
    assert src[:19] == dst[:19] and src[23:] == dst[23:]
    assert addr+19+i32(dst, 19) == 0x64efa28 and t.rel[0x64efa28] == 0x5cad7b0
    a = frame['fde']
    assert a+8+i32(t.read(a, 21), 8) == frame['start']
    assert a+17+i32(t.read(a, 21), 17) == frame['lsda']
    return dst.hex()


def key_path(t):
    for a, site, dst in [
        (0x1b76a80, 0x1b76bb5, 0x278a360),
        (0x1b76a80, 0x1b76c63, 0x27d25c0),
        (0x1b76a80, 0x1b76f78, 0x27de2f0),
        (0x278a360, 0x278a476, 0x1a62250),
        (0x278a360, 0x278a4aa, 0x1b5f110),
        (0x278a360, 0x278a612, 0x2da0390),
        (0x27d25c0, 0x27d26c5, 0x190b2c0),
        (0x27d25c0, 0x27d283e, 0x2da0390),
        (0x27de2f0, 0x27de559, 0x2da0390),
        (0x190b2c0, 0x190b487, 0x1a62250),
        (0x190b2c0, 0x190b68a, 0x1b5f110),
    ]:
        edge(t, a, site, dst)
        print(hex(a), hex(site), 'calls', hex(dst))
    for a, site, desc, label in [
        (0x1a62250, 0x1a638cd, 0x641d080, b'struct UserAndNonce with 2 elements'),
        (0x1b5f110, 0x1b602ba, 0x641f8b0, b'struct UniqueKeyState with 2 elements'),
    ]:
        assert a <= site < t.fde[a] and lea(t, site) == desc
        assert t.read(t.rel[desc], len(label)) == label
        print(hex(a), hex(site), hex(desc), hex(t.rel[desc]), label)
    for site, tag in [(0x1a63c5f, b'u'), (0x1a63c68, b'n'), (0x1b6068c, b'vts'), (0x1b60755, b'qst')]:
        assert t.read(lea(t, site), len(tag)) == tag
        print(hex(site), hex(lea(t, site)), tag)


def value_path(t):
    # Independent map and sequence entry points agree on the value reader.
    for a, site, dst in [
        (0x1a6bdc0, 0x1a6bef5, 0x27bd5e0),
        (0x1a6bdc0, 0x1a6bfa3, 0x2803180),
        (0x1a6bdc0, 0x1a6c2b8, 0x27dc4a0),
        (0x27bd5e0, 0x27bd6d5, 0x1adafa0),
        (0x27bd5e0, 0x27bd6ef, 0x1c2a830),
        (0x2803180, 0x2803261, 0x1924490),
        (0x1924490, 0x192465e, 0x1adafa0),
        (0x1924490, 0x1924683, 0x1c2a830),
        (0x2803180, 0x280333f, 0x2da8cc0),
        (0x27dc4a0, 0x27dc67e, 0x2da8cc0),
        (0x1c2a830, 0x1c2aa3a, 0x1b07aa0),
        (0x1c2a830, 0x1c2ab0e, 0x1b39270),
        (0x1b07aa0, 0x1b07bd5, 0x27c8a90),
        (0x1b07aa0, 0x1b07c83, 0x27ebcd0),
        (0x1b07aa0, 0x1b07f98, 0x27e3610),
        (0x1b39270, 0x1b393a5, 0x279ec10),
        (0x279ec10, 0x279ed07, 0x17bf4a0),
        (0x279ec10, 0x279ed4f, 0x17db330),
        (0x17bf4a0, 0x17bf50d, 0x1a03ff0),
        (0x17bf4a0, 0x17bf7bf, 0x17f9100),
    ]:
        edge(t, a, site, dst)
        print(hex(a), hex(site), 'calls', hex(dst))
    for site, desc, label in [
        (0x1c2af04, 0x641f830, b'struct ValueState with 2 elements'),
        (0x17db5f0, 0x641cec0, b'tuple struct Time with 1 element'),
    ]:
        assert lea(t, site) == desc and t.read(t.rel[desc], len(label)) == label
        print(hex(site), hex(desc), hex(t.rel[desc]), label)
    assert t.read(lea(t, 0x27c8ae9), 7) == b'NoVoter'
    for site in (0x17bf4f5, 0x17bf7a4):
        assert t.read(site, 9) == bytes.fromhex('48c744245014000000')
        print(hex(site), 'mov [rsp+0x50], 20')
    assert lea(t, 0x17f9224) == 0x64366f0 and t.rel[0x64366f0+24] == 0x26a1990
    assert lea(t, 0x26a19ac) == 0x43e1d1 and b'hex string or byte' in t.read(0x43e1d1, 48)
    print('NoVoter at', hex(lea(t, 0x27c8ae9)), 'hex/bytes method', hex(t.rel[0x64366f0+24]))


def resolve(o, sym, public):
    section = sym['st_shndx']
    if not isinstance(section, int):
        return public[sym.name]
    [fn] = [f for f in o.funcs if f[3] == section and f[4] == sym['st_value']]
    return o, fn


def helper(t, obj, f, dst):
    n = t.fde[dst]-dst
    code = t.read(dst, n)
    info = dict(source=sha(f[1]), target=sha(code), compiled=len(f[1]), linked=n)
    if len(f[1]) != n:
        return dict(info, status='length')
    result = c.byte_progress.compare(f[1], code, c.rows_for(f))
    good = result['relocation_qualified'] or result['raw_equal']
    info.update(raw=result['raw_equal_bytes'], fields=len(f[2]),
                outside=result['equal_non_relocation_bytes'],
                differences=result['non_relocation_difference_offsets'][:12])
    bad = []
    if good:
        counts, bad, _ = c.operand_check(t, obj, f, dst)
        info.update(operands=dict(counts), bad=bad)
    return dict(info, status='code' if not good else 'operands' if bad else 'qualified')


def destinations(a, body, rel):
    return [a+x+4+i32(body, x) for x, _, _, _ in rel]


def compare(t, a, o, f, public, helpers, data):
    raw = t.read(a, len(f[1]))
    dest = destinations(a, raw, f[2])
    rows = []
    for (x, k, sym, add), dst in zip(f[2], dest, strict=True):
        assert k in (2, 4, 9) and add == -4
        field = dict(offset=x, kind=k, disp=i32(raw, x), destination=hex(dst))
        if k == 2:
            owner, symbol = (o, sym) if o.referent(sym, 0) else data[sym.name]
            sec, pos, _ = owner.referent(symbol, 0)
            if dst == 0x642e2b8:
                src = owner.bytes(sec)[pos:pos+24]
                assert src[16:] == t.read(dst+16, 8) == struct.pack('<II', 1096, 17)
                assert t.read(t.rel[dst], 64).endswith(b'serde_core/src/de/value.rs')
                kind, path, delta = owner.relocs[sec][pos]
                assert kind == 1
                parent, file = (owner, path) if owner.referent(path, 0) else data[path.name]
                i, j, _ = parent.referent(file, delta)
                length = int.from_bytes(src[8:16], 'little')
                assert parent.bytes(i)[j:j+length].endswith(b'serde_core-1.0.229/src/de/value.rs')
                field['location'] = 'value.rs:1096:17'
            else:
                literal = LITERALS[dst]
                assert t.read(dst, len(literal)) == literal == owner.bytes(sec)[pos:pos+len(literal)]
                field['literal'] = literal.decode()
        elif dst == RESUME:
            assert k == 4 and sym.name == '_Unwind_Resume'
            field['symbol'] = sym.name
        elif dst in FIXED:
            assert k == 9 and t.rel[dst] == FIXED[dst] and FIXED[dst] in t.fde
            suffix = {0x64df480: '_rjem_malloc', 0x64df498: 'handle_error',
                      0x64df4a0: '_rjem_sdallocx', 0x64df4c0: 'panic_in_cleanup',
                      0x64df520: 'panic_const_add_overflow'}
            assert sym.name.endswith(suffix[dst])
            field.update(symbol=sym.name, pointee=hex(t.rel[dst]))
        else:
            if k == 9:
                dst = t.rel[dst]
                field['pointee'] = hex(dst)
            assert dst in t.fde
            owner, fn = resolve(o, sym, public)
            key = hex(dst) + '/' + fn[0]
            if key not in helpers:
                helpers[key] = helper(t, owner, fn, dst)
            field['helper'] = key
        rows.append(field)
    return rows


def run(deps):
    t = c.Target()
    print('node115', c.SHA, 'Capstone', capstone.__version__)
    imports(t)
    key_path(t)
    value_path(t)
    old = json.loads((BASE / 'census.json').read_bytes())
    assert old['target_sha256'] == c.SHA
    selected = [w for w in old['windows'] if LO <= w['start'] < HI]
    assert len(selected) == 56
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    refs = callers(t, {w['start'] for w in selected})
    index = defaultdict(list)
    public, data = {}, {}
    for path in c.objects(deps, 'alt_state_decode'):
        obj = c.Obj(path)
        exported = {s.name for s in obj.st.iter_symbols() if s["st_info"]["bind"] != "STB_LOCAL"}
        for sym in obj.st.iter_symbols():
            if sym.name in exported and isinstance(sym['st_shndx'], int) and sym['st_info']['type'] == 'STT_OBJECT':
                data[sym.name] = obj, sym
        for f in obj.funcs:
            if '4Rows' in f[0] and 'visit_' in f[0]:
                index[sha(f[1])].append((obj, f))
            if f[0] not in exported:
                continue
            if f[0] in public:
                assert public[f[0]][1][1] == f[1]
            public[f[0]] = (obj, f)
    helpers, records = {}, {}
    totals = Counter()
    for w in selected:
        a, end = w['start'], w['end']
        assert frames[a]['end'] == end == t.fde[a] and refs[a]
        code = t.read(a, end-a)
        assert sha(code) == w['target_body_sha256']
        variants = []
        checks = []
        for obj, f in sorted(index[w['body_sha256']], key=lambda pair: pair[1][0]):
            name = c.demangle([f[0]])[0]
            assert '::Rows<' in name and len(f[1]) == end-a
            rel = c.rows_for(f)
            assert [{k: r[k] for k in ('offset', 'type', 'addend')} for r in rel] == w['relocations']
            result = c.byte_progress.compare(f[1], code, rel)
            assert result['relocation_qualified'] and result['raw_equal_bytes'] == w['raw_equal_bytes']
            assert not c.operand_check(t, obj, f, a)[1]
            eh = unwind(t, obj, f, frames[a])
            eh['cie_hex'] = check_cie(t, obj, f, frames[a])
            fields = compare(t, a, obj, f, public, helpers, data)
            good = [r['offset'] for r in fields if 'helper' in r and helpers[r['helper']]['status'] == 'qualified']
            variants.append(dict(symbol=name, prior=name.startswith(w['symbol']), fields=fields, equal_sites=good))
        assert sum(v['prior'] for v in variants) == 1, hex(a)
        assert all(e['lsda_hex'] == eh['lsda_hex'] and e['cfi_hex'] == eh['cfi_hex'] for e in checks)
        for delta in (-1, 1):
            assert not c.byte_progress.compare(f[1], t.read(a+delta, end-a), rel)['relocation_qualified']
        flip = bytearray(code)
        flip[0] ^= 1
        assert not c.byte_progress.compare(f[1], flip, rel)['relocation_qualified']
        for j, r in enumerate(rel):
            flip = bytearray(code)
            flip[r['offset']] ^= 1
            assert c.byte_progress.compare(f[1], flip, rel)['relocation_qualified']
            assert destinations(a, flip, f[2])[j] != int(fields[j]['destination'], 16)
        # The LSDA recorded by unwind comes from the object's own relocated section.
        table = bytes.fromhex(eh['lsda_hex'])
        assert table and table != t.read(frames[a]['lsda']+1, len(table))
        totals.update(bytes=len(code), raw=result['raw_equal_bytes'], outside=result['equal_non_relocation_bytes'],
                      fields=len(rel), lsda=len(table), candidates=len(variants), calls=len(refs[a]))
        records[hex(a)] = dict(end=hex(end), target=sha(code), source=sha(f[1]), callers=refs[a],
                               unwind=eh, variants=variants)
        print(hex(a), hex(end), 'calls', *refs[a], 'LSDA', len(table), 'equal helper sites',
              *(str(len(v['equal_sites'])) + ('*' if v['prior'] else '') for v in variants))
    for start, expected in [('0x27d25c0', {0x190b2c0, 0x2325700, 0x277c050}),
                            ('0x27de2f0', {0x2325700, 0x277c050})]:
        vs = records[start]['variants']
        [prior] = [v for v in vs if v['prior']]
        [nonce] = [v for v in vs if 'Rows<alt_state_decode::UserNonce,' in v['symbol']]
        assert 'Rows<alt_state_decode::Hash32,' in prior['symbol']
        assert set(prior['equal_sites']) < set(nonce['equal_sites'])
        gains = set(nonce['equal_sites']) - set(prior['equal_sites'])
        assert {int(r['destination'], 16) for r in nonce['fields'] if r['offset'] in gains} == expected
        for variant in (prior, nonce):
            [builder] = [helpers[r['helper']] for r in variant['fields'] if r['destination'] == '0x2da0390']
            assert builder['status'] == 'length'
        print(start, 'UserNonce gains', *map(hex, sorted(expected)), 'builder still open')
    for start in ('0x27dc4a0', '0x2803180'):
        vs = records[start]['variants']
        [timed] = [v for v in vs if 'NoVoter, alt_state_decode::Time>' in v['symbol']]
        for v in vs:
            [cleanup] = [helpers[r['helper']] for r in v['fields'] if r['destination'] == '0x277a9b0']
            assert (cleanup['status'] == 'qualified') == (v == timed)
        print(start, 'only Time model matches pair cleanup 0x277a9b0')
    print('totals', dict(totals), 'distinct sources', len({r['source'] for r in records.values()}))
    print('unique helper address/symbol pairs', dict(Counter(h['status'] for h in helpers.values())))
    print('rejected both text shifts, one code flip and LSDA shift per FDE, every field redirect')
    return dict(target=c.SHA, visitors=records, helpers=helpers)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    data = (json.dumps(run(args.deps), sort_keys=True, separators=(',', ':'))+'\n').encode()
    print('comparison.json', sha(data))
    output = HERE / 'comparison.json'
    if args.write:
        output.write_bytes(data)
    else:
        assert output.read_bytes() == data
