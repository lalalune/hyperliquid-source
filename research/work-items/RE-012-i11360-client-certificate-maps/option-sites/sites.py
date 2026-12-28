"""Offline #115 ClientBlocks option sites. Run from repository root."""
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
assert hashlib.sha256((HERE.parent / 'compare.py').read_bytes()).hexdigest() == (
    'e07eee8f6179c2a91d654508958dc9c9c31752e595cf8911988c349260c115c5')
sys.path.insert(0, str(HERE.parent))
from compare import CertificateMachine, PREFIX, HEADER, qc, timeout, base, require

QC = 'core::option::Option<node::consensus::types::Qc>'
PROOF = 'core::option::Option<node::consensus::client_block::CommitProof>'
ordinary = PREFIX + b'\0' + qc()
tc = timeout()[:-1]
sites = [
    ('proof', ordinary, 206, PROOF, HEADER + b'\0' + qc() + qc(), b'\0'),
    ('timeout', PREFIX + tc, 222, QC, qc(), b'\0\0'),
    ('nested', ordinary + b'\1' + HEADER + tc, 412, QC, qc(), qc() + b'\0'),
]


def run():
    m = CertificateMachine()
    m.real |= {0x59532F0, 0x4F34080}
    rows = ['site\tinput\tlimit\tcharged\tleft\tresult\tencoded']
    for name, head, charge, label, present, tail in sites:
        for end, limit, result, left in [
            (b'', charge, 'short:1', 0),
            (b'\x02\x73', charge-1, 'limit', 2),
            (b'\x02\x73', charge, f'variant:2:0:1:{label}', 1),
            (b'\xfb\0\0', charge, f'variant:251:0:1:{label}', 2),
            (b'\xff', charge, f'variant:255:0:1:{label}', 0),
            (b'\0'+tail, 4096, 'clients:1', 0),
            (b'\1'+present+tail, 4096, 'clients:1', 0),
        ]:
            body = head + end
            row = base.observe(m, body, limit).strip()
            _, _, debit, remaining, actual, encoded = row.split('\t')
            require((actual, int(remaining)) == (result, left), row)
            if result == 'clients:1':
                require(encoded == body.hex(), row)
            else:
                require(int(debit) == charge and encoded == '-', row)
            rows.append(name + '\t' + row)
    native = [base.DIGEST]
    for entry in (base.READ, base.WRITE, 0x4FB7760, 0x4FBB010, 0x59D5EA0,
                  0x4E05180, 0x59532F0, 0x4F34080):
        a, b = m.image.exact_fde(entry)
        require(a in m.seen, hex(a))
        native.append(f'FDE {a:#x} {b:#x} ' + hashlib.sha256(m.read_code(a, b-a)).hexdigest())
    for pc in sorted(m.seen):
        i = m.cache[pc]
        if (0x4FB7928 <= pc <= 0x4FB79B3 or 0x4FB7ACE <= pc <= 0x4FB7B1E
                or 0x4E0518D <= pc <= 0x4E05282 or pc in (0x4FBB0AF, 0x59D6275, 0x59D62BE)):
            native.append(f'{pc:#x} {i.op} {m.read_code(pc,i.size).hex()}')
    for addr, value in [(0x917411, PROOF.encode()), (0x917451, QC.encode()),
                        (0x451270, bytes(12)+b'\1\0\0\0')]:
        data = m.memory.bytes_at(addr, len(value))
        require(value == data, hex(addr))
        native.append(f'{addr:#x} data {data.hex()}')
    for file, lines in [('vectors.tsv', rows), ('native.txt', native)]:
        path = HERE / file
        output = '\n'.join(lines)+'\n'
        if sys.argv[1:] == ['--record']:
            path.write_text(output, encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == output, file)
    print(base.DIGEST, 'interpreted replies', len(rows)-1)


if __name__ == '__main__':
    run()
