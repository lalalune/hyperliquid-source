#!/usr/bin/env python3
"""Build only the local #115 layout writer. Read the authenticated node as data."""
from hashlib import sha256
from io import BytesIO
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
NAME = 'RE-002-i11363-pair23-A-layout'
TARGET = 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VERNEED = WORK / 'RE-001-i11363-w46-elf-verneed-rebuild/rebuilt.bin'
CRT = WORK / 'RE-002-node115-crt-plt-source-link/comparison.json'


def sha(data):
    return sha256(data).hexdigest()


def save(filename, data, emit):
    path = HERE / filename
    if emit:
        path.write_bytes(data)
    elif data != path.read_bytes():
        raise ValueError(f'replay mismatch {filename}')


def encoded(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()


def parse(blob):
    reader = BytesIO(blob)
    rows = []
    while header := reader.readline():
        name, start, size = header.decode().split()
        data = reader.read(int(size))
        if not data or len(data) != int(size):
            raise ValueError('short model object')
        rows.append((int(start), name, data))
    rows.sort()
    for (start, _, data), (following, _, _) in zip(rows, rows[1:]):
        if start + len(data) > following:
            raise ValueError('model overlap')
    return rows


def plt_slots(node, data):
    if len(data) != 281 * 8:
        raise ValueError('slot count')
    for i in range(278):
        pc = 0x63f0a40 + 16*i
        code = node[pc-0x1000:pc-0x1000+16]
        slot, info, addend = struct.unpack_from('<QQq', node, 0x16a8b0+24*i)
        value, = struct.unpack_from('<Q', data, 24+8*i)
        displacement, index, branch = struct.unpack_from('<i x I x i', code, 2)
        if (code[:2] != b'\xff\x25' or code[6] != 0x68 or code[11] != 0xe9
                or index != i or pc+16+branch != 0x63f0a30 or value != pc+6
                or slot != pc+6+displacement or slot != 0x64ee170+8*i
                or info & 0xffffffff != 7 or not 0 < info >> 32 < 510 or addend):
            raise ValueError(f'JUMP_SLOT/stub mismatch {i}')


def run(node, emit):
    if len(node) != 105896032 or sha(node) != DIGEST:
        raise ValueError('target identity')
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        binaries = []
        outputs = []
        for i in range(2):
            writer = Path(tmp)/f'writer{i}'
            subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-C', 'opt-level=2',
                            HERE/'layout.rs', '-o', writer], check=True)
            binaries.append(writer)
            outputs.append(subprocess.check_output([writer]))
        if outputs[0] != outputs[1]:
            raise ValueError('nonrepeatable layout')
        rows = parse(outputs[0])
        controls = {}
        for mode in ('swap', 'align', 'file_tls', 'plt'):
            changed = parse(subprocess.check_output([binaries[0], mode]))
            # Measure the changed writer against the same authenticated physical bytes.
            delta = {f'{name}@{start:#x}': sum(a != b for a,b in zip(data,node[start:start+len(data)]))
                     for start,name,data in changed if data != node[start:start+len(data)]}
            if not delta:
                raise ValueError(f'control {mode} undetected')
            controls[mode] = delta
    payload = bytearray()
    proof = dict(target_sha256=DIGEST, model_sha256=sha((HERE/'layout.rs').read_bytes()),
                 two_writer_outputs_equal=True, controls=controls, ranges=[])
    for start, name, data in rows:
        if node[start:start+len(data)] != data:
            raise ValueError(f'raw mismatch {name} at {start:#x}')
        proof['ranges'].append(dict(section=name, file_offset=start, size=len(data),
                                    source_offset=len(payload), sha256=sha(data)))
        payload.extend(data)
        if name == '.got.plt':
            plt_slots(node, data)
            for where in (24, len(data)-1):
                broken = bytearray(data)
                broken[where] ^= 1
                try:
                    plt_slots(node, broken)
                except ValueError as exc:
                    controls[f'slot_bit_flip_byte_{where}'] = str(exc)
                else:
                    raise ValueError('accepted changed PLT slot')
    proof['plt_jump_slots_checked'] = 278
    proof['raw_equal_model_bytes'] = len(payload)
    prior = json.loads(CRT.read_bytes())
    if prior['target_sha256'] != DIGEST:
        raise ValueError('unbound CRT comparison')
    for row in prior['regions']:
        if row['region'] in ('tail', 'got_plt'):
            bias = 0x1000 if row['region']=='tail' else 0x2000
            if sha(node[row['start']-bias:row['end']-bias]) != row['sha256']:
                raise ValueError('CRT region digest')
    verneed = VERNEED.read_bytes()
    if (sha(verneed) != 'dc88232d80442faee86560441e78c842bbb3d88478fd99cece5c01199de847a1'
            or node[0x370c:0x3acc] != verneed):
        raise ValueError('verneed object')
    proof['prior_hashes'] = {str(CRT):sha(CRT.read_bytes()),str(VERNEED):sha(verneed)}
    proof['writer_payload_sha256'] = sha(payload)
    proof_path = str(WORK/NAME/'proof.json')
    source_path = str(WORK/NAME/'layout.bin')
    windows = []
    for name,label,va in [('.interp','x86-64 Linux ELF interpreter name',0x2e0),
                          ('.note.ABI-tag','GNU Linux ABI 3.2.0 note',0x2fc),
                          ('.gnu.version_r','GNU version requirements',0x370c),
                          ('.got.plt','Initial GOT.PLT and 278 lazy stub pointers',0x64ee158)]:
        if name == '.gnu.version_r':
            source, off, n, digest = str(VERNEED),0,len(verneed),sha(verneed)
            kind = 'Rust 1.95.0 verneed object from w46 with placed name offsets'
        else:
            row, = [r for r in proof['ranges'] if r['section']==name]
            source, off, n, digest = source_path,row['source_offset'],row['size'],row['sha256']
            kind = 'Rust 1.95.0 ELF64 layout writer with observed Linux ABI and section geometry'
        windows.append(dict(id='node115-layout-'+name[1:].replace('.','-').lower(),
                            label=label, target='node115',component='foundation',
                            dependency='native-libraries',section=name,address=va,size=n,
                            target_body_sha256=digest,source=dict(path=source,encoding='binary',
                            offset=off,length=n,body_sha256=digest),source_kind=kind,
                            boundary_basis='Complete section in the ELF64 section header table',
                            evidence=proof_path,relocations=None))
    candidate = dict(schema_version=1,targets={'node115':dict(path=TARGET,sha256=DIGEST)},
                     evidence_sha256={proof_path:sha(encoded(proof)),source_path:sha(payload),
                                      str(VERNEED):sha(verneed)}, windows=[], data_windows=windows)
    save('layout.bin',payload,emit)
    save('proof.json',encoded(proof),emit)
    save('candidate.json',encoded(candidate),emit)
    print(NAME, 'node115', DIGEST, flush=True)
    print('two writers agree, raw-equal',len(payload),'bytes in',len(rows),'ranges, no masks', flush=True)
    print('PLT/RELA/GOT.PLT triples 278, controls',len(controls), flush=True)
    print('candidate only:',len(windows),'objects,',sum(x['size'] for x in windows),'bytes', flush=True)


if __name__=='__main__':
    with open(TARGET,'rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as node:
        run(node,sys.argv[1:]==['--emit'])
