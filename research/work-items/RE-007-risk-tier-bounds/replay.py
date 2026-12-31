"""Compare complete tier selectors. Never load the target as executable code."""
import argparse
import bisect
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
prior = P.parent / "RE-007-i3916-risk-rebuild-range-abi/verify.py"
spec = importlib.util.spec_from_file_location("range_abi", prior)
abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abi)
ROOT = 0x3cd80d0
DEST = (0x35c14a0, 0x4550ee0, 0x45510d0, 0x45510d0, 0x4550ee0, 0x6484f70, 0x64df570)
FIELDS = (149, 179, 233, 257, 279, 433, 444)


def callers(node):
    text = node.secs['.text']
    start = text['address']
    body = node.body(start, text['size'])
    starts = sorted(node.fdes)
    found = []
    i = body.find(b'\xe8')
    while 0 <= i <= len(body) - 5:
        site = start + i
        if site + 5 + struct.unpack_from('<i', body, i+1)[0] == ROOT:
            owner = starts[bisect.bisect_right(starts, site)-1]
            end = node.fdes[owner]['end']
            if site+5 <= end:
                for ins in abi.decode(node.body(owner, end-owner), owner):
                    if ins.address == site and ins.mnemonic == 'call' and ins.operands[0].imm == ROOT:
                        print("caller", hex(owner), hex(end), hex(site), ins.bytes.hex())
                        found.append([owner, end, site, ins.bytes.hex()])
        i = body.find(b'\xe8', i+1)
    need(len(found) == 9 and {0x38b532d, 0x38b54dd} <= {r[2] for r in found}, 'callers')
    return found


def pair(src, dst, fields):
    need((len(src), len(dst)) == (448, 450), "whole extents")
    left, right = abi.decode(src), abi.decode(dst)
    pcs = {a.address: b.address for a, b in zip(left, right, strict=True)}
    operands = {o: dest for o, dest in zip(FIELDS, DEST, strict=True)}
    need(tuple(r['offset'] for r in fields) == FIELDS, "complete RELA")
    edges, renamed, shifts = [], [], []
    for a, b in zip(left, right, strict=True):
        x, y = a.address, b.address
        need(a.mnemonic == b.mnemonic, "opcode")
        if a.size != b.size:
            shifts.append([x, y, b.size - a.size])
        if a.mnemonic.startswith('j'):
            need(a.bytes[:a.imm_offset] == b.bytes[:b.imm_offset] and
                 pcs[a.operands[0].imm] == b.operands[0].imm, "branch")
            edges.append([x, y, a.operands[0].imm, b.operands[0].imm])
        elif x + a.size - 4 in operands:
            off = x + a.size - 4
            dest = operands.pop(off)
            need(a.bytes[:-4] == b.bytes[:-4] and a.bytes[-4:] == bytes(4), "field")
            need(ROOT+y+b.size+struct.unpack('<i', b.bytes[-4:])[0] == dest, "destination")
        elif 31 <= x <= 358 and ('r12' in a.op_str or 'r15' in a.op_str):
            renamed_op = a.op_str.replace('r12', '@').replace('r15', 'r12').replace('@', 'r15')
            need(renamed_op == b.op_str, "live register pair")
            renamed.append([x, y, a.op_str, b.op_str])
        else:
            need(a.bytes == b.bytes, "other instruction")
    need(not operands and shifts == [[54,54,1],[89,90,1]], "two SIB bytes")
    return dict(instructions=len(left), branches=edges, registers=renamed, size_changes=shifts)


def compile_mode(mode):
    cmd = ['rustc', '+1.95.0', '--crate-type=lib', '--edition=2021', '-O', '-Coverflow-checks=yes',
           '-Ccodegen-units=16', '-Cllvm-args=-simplifycfg-sink-common=false', '--emit=obj',
           '--cfg', mode, str(P/'range.rs')]
    print('build twice', *cmd, '--out-dir <temporary directory under work>')
    # First reader checks the symbol, FDE extent and Location tuple.
    abi.c.BUILD = cmd
    first = abi.build()
    sym, = [s for s in first if '15recovered_range17h' in s]
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run(cmd+['--out-dir', tmp], check=True)
        second = read_build(Path(tmp), 'range')
        for name, (code, fields) in first.items():
            other, rel, path = second[name]
            need(code == other and rel == [{k:v for k,v in r.items() if k!='location_hex'}
                                           for r in fields], "repeat symbol and relocations")
        unwind = frame(second[sym][2], sym)
    return sym, first, unwind, cmd


def unwind_check(src, dst, delta):
    for k in ('cie', 'personality', 'lsda', 'types', 'sites', 'filters'):
        need(src[k] == dst[k], k)
    need(src['range'] + delta == dst['range'] == 450, "unwind lengths")
    a, b = src['cfa'], dst['cfa']
    need(b.count(b'\x03\x97\x01') == 1 and a.rstrip(b'\0') ==
         b.replace(b'\x03\x97\x01', b'\x03'+struct.pack('<H',407-delta)), "advance_loc2")
    print("CIE", src['cie'].hex(), "CFA", a.hex(), b.hex(), "LSDA", src['lsda'])
    return dict(cie=src['cie'].hex(), source_cfa=a.hex(), target_cfa=b.hex(),
                fde=dst['fde'], lsda=src['lsda'], personality=src['personality'])


def bindings(funcs, fields, t, raw, delta):
    helpers = {}
    need(len(fields)==7, "field count")
    for n,(r,dest) in enumerate(zip(fields,DEST,strict=True)):
        off = r['offset']+delta
        need(off==FIELDS[n]+2 and r['width']==4 and r['addend']==-4
             and r['kind']==(4,4,4,4,4,2,9)[n], "RELA record")
        need(ROOT+off+4+struct.unpack_from('<i',raw,off)[0]==dest, "target operand")
        if n<5:
            body, rel = funcs[r['symbol']]
            target = t.read(dest,t.fde_extent(dest))
            result = abi.compare(body,target,rel)
            need(result['relocation_qualified'], "callee")
            helpers.setdefault(hex(dest), dict(**result, source_sha256=elf.sha(body),
                               target_sha256=elf.sha(target), fields=rel))
            print("callee", off, hex(dest), len(body), result['raw_equal_bytes'], len(rel))
        elif n==5:
            need('location_hex' in r, "checked source location")
        else:
            need('slice_index_fail' in r['symbol'], "slice panic")
    return helpers


def main(write):
    t, node = elf.Target(), uw.load_target()
    raw = t.read(ROOT, t.fde_extent(ROOT))
    print("RE-007 #3916 risk", elf.TARGET_SHA256, hex(ROOT), len(raw), "capstone", capstone.__version__)
    print("target", raw.hex())
    sites = callers(node)
    sec = t.secs['.rela.dyn']
    dyn = {o:v for o,k,v in struct.iter_unpack('<QQq', elf.rodata(t,sec['addr'],sec['size'])) if k==8}
    length,line,col = struct.unpack('<QII',elf.rodata(t,DEST[5]+8,16))
    path = elf.rodata(t,dyn[DEST[5]],length).decode()
    need(path.endswith('library/core/src/slice/index.rs') and (length,line,col)==(79,1020,51), "Location")
    panic = dyn[DEST[6]]
    print(path,line,col,hex(dyn[DEST[5]]),"panic",hex(panic),t.fde_extent(panic))
    guard = abi.certificate(raw,100,268)
    records = []
    payload = bytearray()
    for mode,delta in [('default',2),('compact',13)]:
        sym, funcs, frame_data, cmd = compile_mode(mode)
        code, fields = funcs[sym]
        print(mode,len(code),code.hex())
        fde = unwind_check(frame_data,node.frame(ROOT),delta)
        helpers = bindings(funcs,fields,t,raw,delta)
        rec = dict(start=ROOT,end=ROOT+len(raw),source_length=len(code),symbol=sym,
                   source_body_sha256=elf.sha(code),target_body_sha256=elf.sha(raw),
                   offset=len(payload),command=cmd,object_fields=fields,helpers=helpers,unwind=fde)
        if mode=='default':
            trace = pair(code,raw,fields)
            rec['paired'] = trace
            print("instructions", trace['instructions'], "edges", len(trace['branches']),
                  "renamed",len(trace['registers']),"length changes",trace['size_changes'])
            for i in [0,33,40,54,89,149,213,248,358,389,447]:
                bad = bytearray(code)
                bad[i] ^= 1
                try:
                    pair(bytes(bad),raw,fields)
                except (ValueError, KeyError):
                    print("rejected object mutation",i)
                else:
                    raise ValueError(f'accepted byte {i}')
            for i in [151,181,235,259,281,435,446]:
                bad = bytearray(raw)
                bad[i] ^= 1
                try:
                    pair(code,bytes(bad),fields)
                except ValueError:
                    print("rejected destination mutation",i)
                else:
                    raise ValueError(f'accepted operand {i}')
        else:
            need(abi.certificate(code,87,255)['accepted'] == guard['accepted'], 'guard partition')
            tail = abi.compare(code[87:],raw[100:],[dict(r,offset=r['offset']-87) for r in fields])
            need(code[:35]==raw[:35] and tail['relocation_qualified'], "compact prefix and suffix")
            rec['suffix_only'] = tail
            print("compact guard states",len(guard['accepted']),len(guard['rejected']),
                  "suffix",tail['bytes'],tail['raw_equal_bytes'],tail['equal_non_relocation_bytes'])
        records.append(rec)
        payload.extend(code)
    data = dict(target_sha256=elf.TARGET_SHA256, source_sha256=elf.sha((P/'range.rs').read_bytes()),
                records=records,callers=sites,guard=guard,destinations=DEST,
                location=[dyn[DEST[5]],path,line,col],panic=[panic,t.fde_extent(panic)])
    for name,blob in [('records.json',(json.dumps(data,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',payload)]:
        if write:
            (P/name).write_bytes(blob)
        need((P/name).read_bytes()==blob, name)
        print(name,elf.sha(blob))


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    main(parser.parse_args().write)
