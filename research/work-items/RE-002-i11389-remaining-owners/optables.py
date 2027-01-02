"""revm instruction tables of node 115: opcode -> handler -> registered window (Refs 11389).

The three 256-slot runs of R_X86_64_RELATIVE pointers below hold the EVM instruction handlers
(slot index = opcode; 0xfd points at the registered revm-interpreter REVERT window 0x29996d0 in the
first two). Writes optables.tsv; --check compares the registry-independent columns.
"""
import bisect, glob, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.argv, ARGS = sys.argv[:1], sys.argv[1:]
sys.path.insert(0, str(HERE))
import owners as O

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



TABLES = [0x6441210, 0x6441f00, 0x649eea0]
N = {0x00:'STOP',0x01:'ADD',0x02:'MUL',0x03:'SUB',0x04:'DIV',0x05:'SDIV',0x06:'MOD',0x07:'SMOD',0x08:'ADDMOD',
     0x09:'MULMOD',0x0a:'EXP',0x0b:'SIGNEXTEND',0x10:'LT',0x11:'GT',0x12:'SLT',0x13:'SGT',0x14:'EQ',0x15:'ISZERO',
     0x16:'AND',0x17:'OR',0x18:'XOR',0x19:'NOT',0x1a:'BYTE',0x1b:'SHL',0x1c:'SHR',0x1d:'SAR',0x1e:'CLZ',0x20:'KECCAK256',
     0x30:'ADDRESS',0x31:'BALANCE',0x32:'ORIGIN',0x33:'CALLER',0x34:'CALLVALUE',0x35:'CALLDATALOAD',0x36:'CALLDATASIZE',
     0x37:'CALLDATACOPY',0x38:'CODESIZE',0x39:'CODECOPY',0x3a:'GASPRICE',0x3b:'EXTCODESIZE',0x3c:'EXTCODECOPY',
     0x3d:'RETURNDATASIZE',0x3e:'RETURNDATACOPY',0x3f:'EXTCODEHASH',0x40:'BLOCKHASH',0x41:'COINBASE',0x42:'TIMESTAMP',
     0x43:'NUMBER',0x44:'DIFFICULTY',0x45:'GASLIMIT',0x46:'CHAINID',0x47:'SELFBALANCE',0x48:'BASEFEE',0x49:'BLOBHASH',
     0x4a:'BLOBBASEFEE',0x50:'POP',0x51:'MLOAD',0x52:'MSTORE',0x53:'MSTORE8',0x54:'SLOAD',0x55:'SSTORE',0x56:'JUMP',
     0x57:'JUMPI',0x58:'PC',0x59:'MSIZE',0x5a:'GAS',0x5b:'JUMPDEST',0x5c:'TLOAD',0x5d:'TSTORE',0x5e:'MCOPY',0x5f:'PUSH0',
     0xf0:'CREATE',0xf1:'CALL',0xf2:'CALLCODE',0xf3:'RETURN',0xf4:'DELEGATECALL',0xf5:'CREATE2',0xfa:'STATICCALL',
     0xfd:'REVERT',0xfe:'INVALID',0xff:'SELFDESTRUCT'}
for i in range(32): N[0x60 + i] = 'PUSH%d' % (i + 1)
for i in range(16): N[0x80 + i] = 'DUP%d' % (i + 1); N[0x90 + i] = 'SWAP%d' % (i + 1)
for i in range(5): N[0xa0 + i] = 'LOG%d' % i

def main():
    ws = []
    for f in sorted(glob.glob(str(O.ROOT / 'research/byte-windows/*.json'))):
        for w in json.load(open(f), object_pairs_hook=_strict_object_pairs_264_2334).get('windows', []):
            if w.get('target', 'node115') == 'node115' and isinstance(w.get('start'), int):
                ws.append((w['start'], w['end'], w['id']))
    ws.sort()
    st = [w[0] for w in ws]
    def win(a):
        j = bisect.bisect_right(st, a) - 1
        return ws[j][2] if j >= 0 and ws[j][0] == a else ('inside:' + ws[j][2] if j >= 0 and a < ws[j][1] else 'uncompared')
    lines = ['table\topcode\tname\thandler\tsame_in_other_tables\twindow']
    summ = {}
    for t in TABLES:
        for op in range(256):
            h = O.rel[t + 8 * op]
            same = ','.join(hex(u) for u in TABLES if u != t and O.rel[u + 8 * op] == h) or '-'
            w = win(h)
            lines.append('\t'.join([hex(t), '0x%02x' % op, N.get(op, 'unassigned'), hex(h), same, w]))
            if op in N:
                summ.setdefault(t, {}).setdefault(h, w)
    out = '\n'.join(lines) + '\n'
    p = HERE / 'optables.tsv'
    if '--check' in ARGS:
        cut = lambda s: [l.split('\t')[:5] for l in s.splitlines()]
        ok = cut(p.read_text()) == cut(out)
        print('optables.tsv reproduces (window column is registry-dependent and not compared)' if ok else 'optables.tsv differs')
        if not ok:
            sys.exit(1)
    else:
        p.write_text(out)
    for t in TABLES:
        hs = summ[t]
        un = sorted(h for h, w in hs.items() if w == 'uncompared')
        print(hex(t), 'assigned-opcode handlers', len(hs), 'uncompared', len(un), ' '.join(hex(h) for h in un))

if __name__ == '__main__':
    main()
