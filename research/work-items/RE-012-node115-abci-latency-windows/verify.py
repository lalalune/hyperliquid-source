"""Check both ABCI timing stages and the log writer reached from the sampler."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess

from replay import HERE, DIFF, FINISH, START, STOP, Timing, x
from cases import cases, check, replay, row
from byte_progress import digest, require
import latency_projection_static as projection

SLOTS = {0x64ebbc0: FINISH, 0x64e0990: 0x1629690, 0x64e0fc0: DIFF,
         0x64e1010: 0x1547530, 0x64e0f80: 0x1546570, 0x64e0020: 0x14c3b30,
         0x64e1158: 0x1628bc0, 0x64e1160: 0x162a760, 0x64e13d0: 0x5d0e4c0}
CALLS = {
    0x54446aa: ('ff15', 0x64ebbc0), 0x59ecfcf: ('ff15', 0x64ebbc0),
    0x5a6f9ab: ('ff15', 0x64ebbc0), 0x5a6e85f: ('ff15', 0x64e0990),
    0x5a6e883: ('ff15', 0x64e0fc0), 0x5a6e8f1: ('488d15', 0x64a3648),
    0x5a6e8f8: ('ff15', 0x64e1010), 0x4e3d300: ('ff15', 0x64e0f80),
    0x4e3d383: ('ff15', 0x64e0020), 0x4e3d3fc: ('e8', 0x50e6e50),
    0x50e6e9e: ('e8', 0x51c9fd0), 0x50e6f60: ('e8', 0x14c37f0),
    0x51ca01b: ('e8', 0x5077210), 0x51ca049: ('e8', 0x5077210),
    0x51ca077: ('e8', 0x5077210), 0x51ca0a5: ('e8', 0x5076270),
    0x51ca0cf: ('e8', 0x5076270), 0x51ca0e5: ('e8', 0x520a0e0),
    0x520a0f4: ('e9', 0x5077c80), 0x5077d3a: ('e9', 0x56187a0),
    0x56187fe: ('ff15', 0x64e13d0), 0x5076330: ('e8', 0x4fcd860),
    0x4fcd8b0: ('488d05', 0x57a6f10), 0x57a6f23: ('ff15', 0x64e1158),
    0x57a6f5b: ('ff25', 0x64e1160),
}
KEYS = [(0x51ca007, 0x51ca013, 'hardfork_version'), (0x51ca038, 0x51ca044, 'height'),
        (0x51ca066, 0x51ca072, 'evm_block_num'), (0x51ca094, 0x51ca0a0, 'block_time'),
        (0x51ca0be, 0x51ca0ca, 'begin_block_wall_time'), (0x520a0e8, 0x520a0ef, 'apply_duration')]


def evidence(im):
    def read(va,n):
        p = im.offset(va)
        return im.blob[p:p+n]
    prior = projection.analyze(im.blob)
    require(prior['target_sha256'] == x.SHA256, 'prior target')
    rel = im.relative()
    for slot, dest in SLOTS.items():
        require(rel[slot] == dest, 'slot')
    where = im.location(0x64a3648, rel)
    require(where == ('node/src/abci_latency_sampler.rs',60,41), 'interval Location')
    refs = {}
    for va, (prefix, dest) in CALLS.items():
        op = bytes.fromhex(prefix)
        raw = read(va,len(op)+4)
        require(raw.startswith(op) and va+len(raw)+struct.unpack_from('<i',raw,len(op))[0]==dest,
                f'call or load at {va:#x}')
        if dest == 0x64ebbc0:
            require(read(va-5,5).hex()=='ba01000000','caller delay flag')
        refs[hex(va)] = [raw.hex(),hex(dest)]
    names = []
    for va, size, key in KEYS:
        code = read(va,7)
        ptr = va+7+struct.unpack_from('<i',code,3)[0]
        require(code[:3] == b'\x48\x8d\x35' and read(ptr,len(key)) == key.encode(), 'key')
        require(read(size,5) == b'\xba'+struct.pack('<I',len(key)), 'key length')
        names.append([hex(va),hex(ptr),key])
    for pc, raw in {0x50e6e64:'bf80000000', 0x50e6f4b:'c604030a', 0x57a6f34:'be54000000',
                    0x51ca0d9:'4883c318', 0x51ca090:'488d4b20', 0x51ca0ba:'488d4b2c'}.items():
        require(read(pc,len(raw)//2).hex()==raw, f'operand {pc:#x}')
    fdes = []
    for pc in sorted({im.fde(va)[0] for va in CALLS} | {FINISH, DIFF, 0x1547530,0x1629690,0x14c37f0}):
        _, end = im.exact_fde(pc)
        fdes.append(dict(start=hex(pc),end=hex(end),file_offset=im.offset(pc),sha256=digest(read(pc,end-pc))))
    return dict(interval_site=where, references=refs, slots={hex(k):hex(v) for k,v in SLOTS.items()},
                keys=names, fdes=fdes, begin_raw=read(START,STOP-START).hex(),
                finish_raw=read(FINISH,prior['bytes']).hex(), difference_raw=read(DIFF,411).hex())


def controls(im, rows, expected):
    changes = {
        0x5a6e871: (0x84,0x85), 0x5a6e8e2: (0x5d,0x5f), 0x5a6e8e5: (1,2),
        0x5a6e90f: (8,4), 0x51c9aa7: (0x84,0x85), 0x51c9aca: (0x84,0x85),
        0x51c9af7: (0x9c,0x9f), 0x51c9b0c: (0x73,0x72), 0x51c9b7d: (1,2),
        0x51c9bdd: (0x5f,0x5d), 0x51c9c04: (0x5d,0x5f), 0x51c9c54: (0x48,0x40),
        0x51c9c5a: (0x28,0x20), 0x51c9c71: (0x70,0x71), 0x51c9c8d: (0x74,0x75),
        0x162a406: (0x80,0x81),
    }
    caught = {}
    for va, (before,after) in changes.items():
        require(im.blob[im.offset(va)] == before,'control byte')
        mutant = Timing(im,{va:after})
        for i,case in enumerate(rows):
            reason = 'changed output'
            try:
                if replay(mutant,i,case) == expected[i]:
                    continue
            except (ValueError,x.Halt) as exc:
                reason = str(exc)
            caught[hex(va)] = dict(before=before,after=after,first_case=i,reason=reason)
            break
        require(hex(va) in caught, f'undetected mutation {va:#x}')
    return caught


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('programs', nargs=2, type=Path, help='independent rebuilt Rust clients')
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    im = x.load_image()
    proof = evidence(im)
    rows = list(cases())
    inputs = [row(i,c)[0] for i,c in enumerate(rows)]
    raw = ('\n'.join(inputs)+'\n').encode()
    a,b = args.programs
    require(not a.samefile(b), 'two independent builds')
    # Only the locally rebuilt client is an executable input here.
    for path in (a,b):
        require(path.name == 'abci_latency' and path.resolve().is_relative_to(HERE.parents[2]/'work'),
                'expected built client under work/')
    outputs = [subprocess.check_output([p],input=raw) for p in (a,b)]
    require(outputs[0] == outputs[1], 'rebuild output drift')
    results = outputs[0].decode().splitlines()
    require(len(results)==len(rows), 'result count')
    m = Timing(im)
    expected = []
    counts = Counter()
    lines = ['input\tobserver_bits\tjson\tstatic_events']
    for i, case in enumerate(rows):
        result = replay(m,i,case)
        expected.append(result)
        check(results[i],result)
        counts.update(v if isinstance(v,str) else hex(v[0]) for v in result[2])
        if result[1] and result[1]['apply_duration'] > 60:
            counts['uncapped_over_60'] += 1
        lines.append('\t'.join([inputs[i],results[i],json.dumps(result[2],separators=(',',':'))]))
    mutations = controls(im,rows,expected)
    summary = dict(cases=len(rows),steps=m.steps,distinct_sites=len(m.seen),counts=dict(counts),
                   input_sha256=digest(raw),output_sha256=digest(outputs[0]),mutations=len(mutations))
    doc = dict(target_sha256=x.SHA256,**summary,controls=mutations,**proof)
    for file, value in [('records.json', json.dumps(doc,indent=2)+'\n'),('cases.tsv','\n'.join(lines)+'\n')]:
        if args.write:
            (HERE/file).write_text(value)
        require((HERE/file).read_text()==value,f'drift {file}')
    print(x.SHA256,json.dumps(summary,sort_keys=True))


if __name__=='__main__':
    main()
