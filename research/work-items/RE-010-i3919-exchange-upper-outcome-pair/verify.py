"""Static #115 paired-FDE closure audit; no source or byte-window credit."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import load_image, SHA256
from byte_progress import require

PAIRS = [(0x55d46f0, 0x55d5540, 3658), (0x55d4420, 0x55d4150, 706)]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

def read(im, va, size):
    p = im.offset(va)
    return im.blob[p:p+size]

def sha(b):
    return hashlib.sha256(b).hexdigest()

def decode(blob, start):
    rows = []
    for i in MD.disasm(blob, start):
        refs = []
        for o in i.operands:
            if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP:
                refs.append(dict(kind='rip', offset=i.disp_offset, size=i.disp_size,
                                 destination=i.address+i.size+o.mem.disp))
            elif o.type == x86.X86_OP_IMM and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)):
                refs.append(dict(kind='branch', offset=i.imm_offset, size=i.imm_size, destination=o.imm))
        rows.append(dict(offset=i.address-start, bytes=i.bytes.hex(), mnemonic=i.mnemonic,
                         operands=i.op_str, refs=refs))
    require(sum(len(bytes.fromhex(r['bytes'])) for r in rows) == len(blob), 'decode incomplete')
    return rows

def difference(a, b):
    require(len(a) == len(b), 'instruction count')
    out = []
    for x, y in zip(a, b):
        require(x['offset'] == y['offset'], 'instruction alignment')
        if x['bytes'] == y['bytes']:
            continue
        xb, yb = bytearray.fromhex(x['bytes']), bytearray.fromhex(y['bytes'])
        require(len(x['refs']) == len(y['refs']), 'reference count')
        refs = []
        for l, r in zip(x['refs'], y['refs']):
            require((l['kind'], l['offset'], l['size']) == (r['kind'], r['offset'], r['size']), 'reference shape')
            refs.append(dict(kind=l['kind'], left=hex(l['destination']), right=hex(r['destination']),
                             same_destination=l['destination'] == r['destination']))
            xb[l['offset']:l['offset']+l['size']] = bytes(l['size'])
            yb[r['offset']:r['offset']+r['size']] = bytes(r['size'])
        out.append(dict(offset=hex(x['offset']), left=x['bytes'], right=y['bytes'],
                        same_non_address_bytes=xb == yb, references=refs))
    return out

def main(save):
    im = load_image(expected=SHA256)
    records, disassembly, controls = [], [], 0
    for a, b, size in PAIRS:
        require(im.exact_fde(a) == (a, a+size) and im.exact_fde(b) == (b, b+size), 'FDE')
        left, right = read(im, a, size), read(im, b, size)
        la, lb = decode(left, a), decode(right, b)
        diff = difference(la, lb)
        different_refs = [(r['offset'], x['left'], x['right']) for r in diff for x in r['references'] if not x['same_destination']]
        if size == 3658:
            require(len(la) == 810 and len(diff) == 51, 'parent shape')
            require(all(r['same_non_address_bytes'] for r in diff), 'parent non-address bytes')
            require(different_refs == [('0xb07', '0x55d4420', '0x55d4150')], 'parent callee distinction')
        else:
            require(different_refs == [('0xe9', '0x5551d00', '0x5552cc0'), ('0x127', '0x5551d00', '0x5552cc0')], 'helper callees')
            require([r['offset'] for r in diff if not r['same_non_address_bytes']] == ['0x265'], 'helper layout')
        references = []
        for start, rows in [(a, la), (b, lb)]:
            for row in rows:
                for ref in row['refs']:
                    dest = ref['destination']
                    if start <= dest < start+size:
                        require(dest-start in {r['offset'] for r in rows}, 'internal branch boundary')
                        continue
                    identity = dict(destination=hex(dest))
                    if ref['kind'] == 'branch':
                        if dest == 0x63f0a50:
                            identity['kind'] = 'PLT (unresolved here)'
                        else:
                            identity.update(kind='exact-FDE', end=hex(im.exact_fde(dest)[1]))
                    elif dest in im.relative():
                        resolved = im.relative()[dest]
                        identity.update(kind='R_X86_64_RELATIVE', addend=hex(resolved))
                        if dest in (0x6493b30, 0x64aa4e8):
                            identity['location'] = im.location(dest, im.relative())
                        else:
                            identity['callee_end'] = hex(im.exact_fde(resolved)[1])
                    else:
                        identity.update(kind='data-prefix (not inferred extent)', first_32_bytes=read(im, dest, 32).hex())
                    references.append(dict(site=hex(start+row['offset']), **identity))
        # Bypass the artifact/body hashes: redirect each differing address operand
        # to a different valid FDE, including the permitted paired-call sites.
        for row in lb:
            for ref in row['refs']:
                if b <= ref['destination'] < b+size or ref['size'] != 4:
                    continue
                bad = bytearray(right)
                at = row['offset']+ref['offset']
                replacement = 0x5551d00 if ref['destination'] != 0x5551d00 else 0x5552cc0
                struct.pack_into('<i', bad, at, replacement-(b+row['offset']+len(bytes.fromhex(row['bytes']))))
                require(difference(la, decode(bad, b)) != diff, 'redirect accepted')
                controls += 1
        for at in (0, size-1):
            bad = bytearray(right); bad[at] ^= 1
            try:
                changed = difference(la, decode(bad, b)) != diff
            except (ValueError, AssertionError):
                changed = True
            require(changed, 'opcode corruption accepted'); controls += 1
        records.append(dict(left=hex(a), right=hex(b), bytes=size, instructions=len(la),
                            left_sha256=sha(left), right_sha256=sha(right), differences=diff, references=references))
        disassembly.append(dict(left=la, right=lb))
        print(hex(a), hex(b), size, 'bytes each;', len(la), 'instructions;', len(diff), 'differing instructions')
    closure = json.loads((HERE.parent/'RE-010-i3919-exchange-upper-closure/ranges.json').read_text())
    callers = []
    for start, site, dest in [(0x55cfe90, 0x55d1d07, 0x55d5540), (0x55d1ff0, 0x55d3e67, 0x55d46f0)]:
        old = next(r for r in closure['rows'] if int(r['start'],16) == start)
        end = im.exact_fde(start)[1]; blob = read(im,start,end-start)
        require(sha(blob) == old['sha256'], 'caller hash')
        rows = decode(blob,start)
        call = next(r for r in rows if r['offset'] == site-start)
        require(call['mnemonic'] == 'call' and call['refs'][0]['destination'] == dest, 'pinned caller')
        locs = []
        for addr, loc, raw in old['location_leas']:
            require(read(im,int(addr,16),len(bytes.fromhex(raw))).hex() == raw, 'Location LEA')
            decoded = im.location(int(loc,16),im.relative())
            require('exchange/impl_outcome_deploy.rs' in decoded[0], 'exchange attribution')
            locs.append(decoded)
        require(locs, 'no Locations')
        callers.append(dict(start=hex(start), end=hex(end), sha256=sha(blob), site=hex(site), callee=hex(dest), locations=locs))
    proof = dict(target_sha256=SHA256, records=records, callers=callers, negative_controls=controls,
                 reconstruction_credit=0, denominator_closed=False)
    for name, value in [('records.json',proof), ('disassembly.json',disassembly)]:
        text = json.dumps(value,indent=2, sort_keys=True)+'\n'
        if save: (HERE/name).write_text(text)
        require((HERE/name).read_text() == text, 'archive drift: '+name)
    print(controls, 'redirect/opcode controls rejected; two exchange caller sites pinned')
    # Replay the independently authored helper source from two freshly cleared
    # build roots. This is a control only, not a reconstruction of the parents.
    helper = HERE.parent/'RE-010-node115-exchange-settle-outcome'
    source = (helper/'verify.py').read_text()
    require('WORK =' in source, 'helper work path')
    import importlib.util
    spec = importlib.util.spec_from_file_location('settle_control', helper/'verify.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    for label in ('a','b'):
        shutil.rmtree(module.WORK/label, ignore_errors=True)
    replay = subprocess.check_output([sys.executable,str(helper/'verify.py')],cwd=ROOT,text=True)
    print('Existing helper reconstruction, two clean offline locked builds:')
    print(replay,end='')
    print('No new windows, source operands, denominator or gate credit')

if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--save',action='store_true')
    main(p.parse_args().save)
