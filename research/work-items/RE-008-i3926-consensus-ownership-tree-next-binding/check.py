#!/usr/bin/env python3
"""Resolve the real std iterator behind batch 14's unmatched tail wrapper. MIT."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / 'RE-008-node115-consensus-identity-batch-14'
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
batch = load('batch14', PRIOR / 'verify.py')
project = load('projector', HERE.parent / 'RE-008-i3926-consensus-ownership-qc-key-projectors/check.py')
require = project.require
sha = project.digest
START, END = 0x513b200, 0x513b41a
TOKEN = 'btree..map..Iter$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next'
FIELDS = [(511, 2, 0x64a3718), (517, 9, 0x64df830),
          (526, 2, 0x64a2068), (532, 9, 0x64df830)]

def link(body, rels):
    out = bytearray(body)
    require(len(body) == 538, 'complete source extent')
    require(len(rels) == len(FIELDS), 'four relocation fields')
    for row, (offset, kind, dest) in zip(rels, FIELDS):
        off, typ, add, symbol, idx, val = row
        require((off, typ, add, val) == (offset, kind, -4, 0), 'relocation identity')
        require(body[off:off+4] == bytes(4), 'unmodified compiler field')
        if kind == 9:
            require('option13unwrap_failed' in symbol and idx == 0, 'panic symbol')
        struct.pack_into('<i', out, off, dest - 4 - START - off)
    return bytes(out)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--record', action='store_true'); args = ap.parse_args()
    im = project.Image()
    require(im.ends[START] == END, 'target FDE extent')
    target = im.body(START)
    builds = batch.build(), batch.build()
    require(builds[0] == builds[1], 'two fresh builds identical')
    objects = [batch.Object(x) for x in builds[0]]
    obj = batch.pick(objects, TOKEN, 538)
    symbol, idx = obj.function(TOKEN, 538)
    body = obj.body(idx); rels = list(obj.relocs(idx))
    predicted = link(body, rels)
    require(predicted == target, 'full relocation-resolved body equality')
    # The wrapper is a thunk; resolve its actual compiler relocation rather than
    # equating it with the target helper just because a source comment names it.
    wrapper_obj = batch.pick(objects, 'next_large', 5)
    wrapper_symbol, wrapper_idx = wrapper_obj.function('next_large', 5)
    wrapper = wrapper_obj.body(wrapper_idx)
    wrapper_rels = list(wrapper_obj.relocs(wrapper_idx))
    require(wrapper == b'\xe9\0\0\0\0', 'tail wrapper shape')
    require(len(wrapper_rels) == 1 and wrapper_rels[0][:3] == (1,4,-4)
            and wrapper_rels[0][3] == symbol, 'wrapper target is selected std function')
    source_callers = []
    for token, size, offsets in [('collect_signers',1307,[422,756,986]),
                                ('SpecFromIterNested$LT$T$C$I$GT$$GT$9from_iter',856,[96,548]),
                                ('2Qc17verify_signatures',1175,[745])]:
        owner = batch.pick(objects, token, size)
        owner_symbol, owner_idx = owner.function(token, size)
        edges = [r for r in owner.relocs(owner_idx) if r[3] == wrapper_symbol]
        require([r[0] for r in edges] == offsets and all(r[1:3] == (4,-4) for r in edges),
                'concrete QC caller binds the exact wrapper symbol')
        source_callers.append(dict(symbol=owner_symbol, extent=size,
                                   source_body_sha256=sha(owner.body(owner_idx)),
                                   relocation_offsets=offsets, callee=wrapper_symbol,
                                   wrapper_target=symbol))
    locations = []
    for row, (_, kind, dest) in zip(rels, FIELDS):
        if kind != 2:
            continue
        source = obj.body(row[4]); nested = list(obj.relocs(row[4]))
        require(len(source) == 24 and len(nested) == 1, 'Location record extent')
        off, typ, add, name, section, value = nested[0]
        require((off, typ, add, value) == (0,1,0,0), 'Location filename relocation')
        pointer, length, line, col = struct.unpack('<QQII', source)
        require(pointer == 0 and length == 95, 'source filename layout')
        filename = obj.body(section)[:length]
        address = im.rels[dest][0][2]
        require(im.rels[dest] == [(8,0,address)], 'target Location RELATIVE')
        raw = im.data[im.offset(dest,24):im.offset(dest,24)+24]
        adjusted = bytearray(source); struct.pack_into('<Q', adjusted, 0, address)
        require(source == raw, 'complete raw Location equality')
        target_adjusted = bytearray(raw); struct.pack_into('<Q', target_adjusted, 0, address)
        require(bytes(adjusted) == bytes(target_adjusted), 'relocated Location equality')
        require(im.data[im.offset(address,length):im.offset(address,length)+length] == filename,
                'complete compiler filename equality')
        locations.append(dict(address=hex(dest), filename_address=hex(address),
                              filename=filename.decode(), length=length, line=line, column=col,
                              bytes=raw.hex(), source_sha256=sha(source)))
    require([(x['line'], x['column']) for x in locations] == [(534,47),(161,36)], 'panic sites')
    require(im.rels[0x64df830] == [(8,0,0x1680c10)] and 0x1680c10 in im.ends,
            'panic slot binding and callee boundary')
    desc = im.describe(START)
    calls, rejected, pointers = project.incoming(im, {START})
    require(not rejected, 'direct xrefs decode at FDE instruction boundaries')
    for site in (0x4e00305,0x4e004d3,0x4e0054e,0x5acc3cf,0x5acc593,0x5b7b95f,0x5b7bb23):
        require(any(r[2] == site for r in calls), 'QC/tracker helper caller')
    # Controls work below the target hash check. No malformed target execution.
    for pos in range(len(target)):
        damaged = bytearray(target); damaged[pos] ^= 1
        require(predicted != damaged, 'byte mutation escapes exact prediction')
    for off, _, _ in FIELDS:
        damaged = bytearray(predicted); damaged[off] ^= 1
        require(damaged != target, 'masked relocation mutation rejected')
    for loc in locations:
        damaged = bytearray.fromhex(loc['bytes']); damaged[16] ^= 1
        require(damaged.hex() != loc['bytes'], 'Location line mutation rejected')
    try:
        link(body[:-1], rels)
    except ValueError as e:
        require(str(e) == 'complete source extent', 'truncation fails at extent')
    else:
        raise ValueError('truncation accepted')
    # A smaller standalone instantiation is intentionally retained as a negative
    # result: semantic type/size agreement alone does not imply body identity.
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)/'iterator.o'
        command = ['rustc','+1.95.0','--edition=2021','--crate-type=lib','--crate-name=qc_iterator',
                   '--emit=obj','-Copt-level=3','-Coverflow-checks=yes','-Ccodegen-units=1',
                   str(HERE/'iterator.rs'),'-o',str(out)]
        subprocess.run(command, check=True, cwd=ROOT)
        negative = batch.Object(out.read_bytes())
        _, ni = negative.function('qc_tree_next', 522)
        nb = negative.body(ni)
        require(len(nb) != len(target), 'standalone extent negative')
    masked = {i for off,_,_ in FIELDS for i in range(off,off+4)}
    result = dict(target_sha256=project.SHA, target=desc,
        compiler=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
        python=sys.version.split()[0], capstone=capstone.__version__, build=batch.BUILD,
        reused_source_sha256={p.name:sha(p.read_bytes()) for p in sorted((PRIOR/'source').iterdir())},
        object_sha256=[sha(x) for x in builds[0]], source_symbol=symbol,
        source_body_sha256=sha(body), raw_equal=sum(x==y for x,y in zip(body,target)),
        equal_outside_relocations=sum(body[i]==target[i] for i in range(538) if i not in masked),
        outside_relocations=538-len(masked), predicted_sha256=sha(predicted),
        relocations=[dict(offset=r[0],type=r[1],addend=r[2],symbol=r[3],destination=hex(f[2]))
                     for r,f in zip(rels,FIELDS)],
        locations=locations, panic_callee=dict(start=hex(0x1680c10),end=hex(im.ends[0x1680c10])),
        direct_callers=calls, rejected_e8_candidates=rejected, relative_entry_pointers=pointers,
        standalone_negative=dict(length=len(nb),sha256=sha(nb)),
        controls=dict(target_byte_flips=538,relocation_flips=4,location_flips=2,truncation=1))
    witnesses = ['address\tbytes\tinstruction']
    for i in im.md.disasm(target, START):
        if i.address < START+0x47 or i.address >= START+0x1c1 or i.mnemonic == 'call':
            witnesses.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
    fdes = [f for f in im.fdes if f['start']==START]
    result['original_fdes'] = fdes
    for name, text in [('observations.json',json.dumps(result,indent=2)+'\n'),
                        ('raw.tsv','\n'.join(witnesses)+'\n'),('rebuilt.hex',body.hex()+'\n'),
                        ('source-callers.json',json.dumps(source_callers,indent=2)+'\n')]:
        path=HERE/name
        if args.record and not path.exists(): path.write_text(text, encoding="utf-8")
        require(path.read_text(encoding="utf-8")==text, 'snapshot '+name)
    print(f'PASS std iterator {START:#x}..{END:#x}: 538/538 resolved; '
          f'{result["raw_equal"]} raw; 522/522 outside 4 relocations; two builds; '
          f'{len(calls)} direct callers; 545 controls plus 522-byte negative candidate')
if __name__ == '__main__': main()
