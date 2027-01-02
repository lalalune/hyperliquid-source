"""RE-001 #3906. Locus account-abstraction set comparison, node #115."""
import argparse
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-pmr-27dc7f0'))
from sets import ARRAY, JSON, c, compare, edge, imports, lea, sha

ITEM = 'map_rows::AbstractionKind'
GROW, BUILD, NEXT, DROP, VECTOR = 0x64e65b0, 0x2da1e80, 0x2443a40, 0x2474630, 0x277a840
CASES = {
    0x27d7d30: (1050, 0x1a93c90, 0x1a93e73, 0x1b4dc30, ARRAY),
    0x27f94f0: (842, 0x2d96820, 0x2d96911, 0x1dca3c0, JSON),
}


def anchors(t):
    imports(t)
    edge(t, 0x1ac8460, 0x1ac9585, 0x1a93c90)
    edge(t, 0x1ac8460, 0x1acb44a, 0x1a93c90)
    edge(t, 0x1f7e100, 0x1f7ede9, 0x2d96820)
    fields = b'ctxclssclftrustchnpdluaRblpqusctruacvlthcmpmumscstruct Locus with 16 elements'
    for site in (0x1ac88fe, 0x1f7f383):
        if not (t.read(lea(t, site), len(fields)) == fields):
            raise AssertionError()
        print('field reference', hex(site), hex(lea(t, site)), fields.decode())
    edge(t, 0x1dca3c0, 0x1dca65b, 0x1e39250)
    edge(t, 0x1e39250, 0x1e39546, NEXT)
    edge(t, 0x1e39250, 0x1e3937c, 0x2417d70)
    edge(t, 0x2417d70, 0x2417dfa, 0x1e21fc0)
    edge(t, 0x1e21fc0, 0x1e22089, 0x23c6720)
    edge(t, 0x2417d70, 0x2417e59, 0x1deba10)
    edge(t, 0x1deba10, 0x1debabf, 0x23c6720)
    table = lea(t, 0x23c6832)
    if not (table == 0x642f400):
        raise AssertionError()
    for index, name in enumerate([b'Perp', b'Spot', b'Token', b'Pdi', b'ActivateDexAbstraction',
                                  b'ActivateUnifiedAccount', b'AllBoleTokens']):
        slot = table + 16*index
        length, = struct.unpack('<Q', t.read(slot+8, 8))
        if not (t.read(t.rel[slot], length) == name):
            raise AssertionError()
        print('variant', index, hex(slot), hex(t.rel[slot]), name.decode())
    edge(t, DROP, 0x24746a6, NEXT)
    if not (t.read(0x2443a80, 7) == bytes.fromhex('0fb78fba000000')):
        raise AssertionError()
    if not (t.read(0x2443b3a, 5) == bytes.fromhex('be20010000')):
        raise AssertionError()
    if not (t.read(0x27d7d4c, 6) == b'\x81\xfd' + struct.pack('<I', (1<<20)//48)):
        raise AssertionError()
    if not (t.read(0x27d7f68, 5) == bytes.fromhex('488b4c0518')):
        raise AssertionError()
    if not (t.read(0x27d7fe6, 4) == bytes.fromhex('4983c630')):
        raise AssertionError()
    if not (t.read(0x5f7454, 13) == b'duplicate key'):
        raise AssertionError()


def enum_helpers(deps):
    t = c.Target()
    targets = {0x23c6720: 'visit_str', 0x2417d70: 'deserialize',
               0x1deba10: 'VariantAccess', 0x1e21fc0: 'UnitVariantAccess',
               0x1c6c000: 'btree::node'}
    t.bylen.clear()
    for a in targets:
        t.bylen[t.fde[a]-a].append(a)
    found = c.candidates(t, deps, 'map_rows')
    for a, role in targets.items():
        [(obj, fn)] = found[a]
        name, body = fn[:2]
        symbol = c.demangle([name])[0]
        if not (ITEM in symbol and role in symbol):
            raise AssertionError()
        target = t.read(a, len(body))
        result = c.byte_progress.compare(body, target, c.rows_for(fn))
        counts, bad, _ = c.operand_check(t, obj, fn, a)
        if not (not bad and result['relocation_qualified']):
            raise AssertionError()
        if a == 0x23c6720:
            if not (counts['jump-table'] == 1):
                raise AssertionError()
            # Resolve each object &str through its own data relocation.
            [(sym, add)] = [(sym, add) for off, _, sym, add in fn[2] if off == 0x115]
            section, base, _ = obj.referent(sym, add + 4)
            for i in range(7):
                offset = base + 16*i
                kind, text, bias = obj.relocs[section][offset]
                if not (kind == 1):
                    raise AssertionError()
                sec, start, _ = obj.referent(text, bias)
                length, = struct.unpack_from('<Q', obj.bytes(section), offset+8)
                slot = 0x642f400 + 16*i
                if not (struct.pack('<Q', length) == t.read(slot+8, 8)):
                    raise AssertionError()
                if not (obj.bytes(sec)[start:start+length] == t.read(t.rel[slot], length)):
                    raise AssertionError()
        if a == 0x2417d70:
            if not (counts['jump-table'] == 2):
                raise AssertionError()
        print('nested', role, hex(a), len(body), sha(body), 'raw', result['raw_equal_bytes'],
              'non-reloc', result['equal_non_relocation_bytes'], 'fields', len(fn[2]))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    compare(args, HERE, anchors, CASES, ITEM, (GROW, BUILD, NEXT, DROP, VECTOR),
            (NEXT, DROP, VECTOR, 0x1b4dc30, 0x1dca3c0, 0x43bc3d0))
    enum_helpers(args.deps)
