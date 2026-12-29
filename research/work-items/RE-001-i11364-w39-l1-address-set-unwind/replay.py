#!/usr/bin/env python3
# MIT. Static-only replay; neither target nor compiled ELF is executed.
import sys
sys.dont_write_bytecode = True
import hashlib, json, runpy, struct, subprocess, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / 'RE-010-node115-chain-ext-address-sets'
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records, uleb, sleb
H = lambda b: hashlib.sha256(b).hexdigest()
v = runpy.run_path(str(OLD / 'verify.py'))
v['build'].__globals__['CARGO'] += ['-j', '2']

def read(data, secs, va, n):
    return v['read'](data, secs, va, n)

def raw_record(data, secs, va):
    n = struct.unpack('<I', read(data, secs, va, 4))[0] + 4
    return read(data, secs, va, n)

def require(ok, message):
    if not ok:
        raise ValueError(message)

def normalized(raw, masks):
    b = bytearray(raw)
    for off, size in masks:
        b[off:off+size] = bytes(size)
    return bytes(b)

def diff(a, b, masks=()):
    require(len(a) == len(b), 'comparison lengths')
    na, nb = normalized(a, masks), normalized(b, masks)
    return dict(length=len(a), raw_equal=a == b,
                raw_difference_offsets=[i for i,(x,y) in enumerate(zip(a,b)) if x != y],
                masks=[dict(offset=o, size=n) for o,n in masks],
                normalized_equal=na == nb,
                normalized_difference_offsets=[i for i,(x,y) in enumerate(zip(na,nb)) if x != y])

def lsda(data):
    require(data[:2] == b'\xff\x9b', 'LSDA encodings')
    delta, pos = uleb(data, 2, len(data))
    base = pos + delta
    require(data[pos] == 1, 'ULEB call-site encoding')
    size, pos = uleb(data, pos+1, len(data))
    end = pos + size
    require(end < base < len(data), 'LSDA bounds')
    sites = []
    while pos < end:
        row = []
        for _ in range(4):
            value, pos = uleb(data, pos, end)
            row.append(value)
        require(row[0]+row[1] <= 968 and row[2] < 968, 'call-site function bounds')
        sites.append(row)
    require({r[3] for r in sites} == {0,1}, 'selected action indices')
    value, pos = sleb(data, end, base)
    link, pos = sleb(data, pos, base)
    require((value, link) == (-1, 0), 'single negative-filter action')
    require(not any(data[pos:base]), 'action/type alignment padding')
    require(data[base] == 0, 'empty exception specification')
    return dict(payload_bytes=base+1, call_site_table_bytes=size, call_sites=sites,
                action_offset=end, action_filter=value, action_link=link,
                type_table_base_offset=base, positive_type_entries=0,
                exception_specification=[], padding_hex=data[base+1:].hex())

def inspect(data, starts):
    secs = sections(data)
    cies, fdes = eh_frame_records(data, secs)
    dynamic, glob = v['dynamic'](data, secs)
    out = []
    for start in starts:
        f, = [f for f in fdes if f['start'] == start]
        c = cies[f['cie']]
        fr = raw_record(data, secs, f['fde'])
        cr = raw_record(data, secs, f['cie'])
        require(len(fr)==84 and fr[16]==4 and len(cr)==32 and cr[9:14]==b'zPLR\0', 'record shape')
        require(c['personality_slot'] in dynamic, 'personality RELATIVE relocation')
        lr = read(data, secs, f['lsda'], 64)
        parsed = lsda(lr)
        require(parsed['payload_bytes'] == 61 and parsed['padding_hex']=='000000', 'LSDA exact extent')
        # Resolve the RELA addend; on-disk slot contents need not equal it.
        personality = dynamic[c['personality_slot']]
        slot_value=struct.unpack('<Q',read(data,secs,c['personality_slot'],8))[0]
        offsets = {}
        for name, addr in [('fde', f['fde']), ('cie', f['cie']), ('lsda', f['lsda'])]:
            section, = [s for s in secs if s['type']!=8 and s['address'] and s['address']<=addr<s['address']+s['size']]
            offsets[name] = dict(section=section['name'], file_offset=section['offset']+addr-section['address'])
        out.append(dict(fde=f, cie=c, file_coordinates=offsets, personality_va=personality, personality_disk_slot_value=slot_value,
                        fde_hex=fr.hex(), cie_hex=cr.hex(), lsda_hex=lr.hex(), lsda_decoded=parsed))
    return out

def controls(target, compiled):
    passed = []
    for label, key, masks, off in [('fde-range','fde_hex',[(4,8),(17,4)],12),
                                  ('fde-program','fde_hex',[(4,8),(17,4)],21),
                                  ('cie-cfa','cie_hex',[(19,4)],25),
                                  ('lsda-site','lsda_hex',[],5)]:
        a,b = bytes.fromhex(target[key]),bytes.fromhex(compiled[key])
        bad=bytearray(b); bad[off]^=1
        require(not diff(a,bytes(bad),masks)['normalized_equal'], 'missed '+label)
        passed.append(label)
    for label,bad in [('truncated-lsda', bytes.fromhex(target['lsda_hex'])[:60]),
                      ('bad-callsite-length', bytes.fromhex(target['lsda_hex'])[:4]+b'\x7f'+bytes.fromhex(target['lsda_hex'])[5:])]:
        try:
            lsda(bad)
        except (ValueError, IndexError):
            passed.append(label)
        else:
            raise ValueError('missed '+label)
    return passed

def main():
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(H(target)==v['SHA'], 'target SHA-256')
    registry = json.loads(subprocess.check_output(['git','show','origin/main:research/byte-windows.json']))
    captured = v['target']()
    windows = v['WINDOWS']
    selected = []
    for name,start,end,_ in windows:
        row, = [w for w in registry['windows'] if w['component']=='l1-shared' and w['start']==start and w['end']==end]
        require(row['target_body_sha256']==H(captured[len(selected)][0]), 'latest registry binding')
        selected.append(row['id'])
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        first = v['build'](Path(d)/'first')
        second = v['build'](Path(d)/'second')
        require(first==second, 'two-build bodies')
        # Reuse original full body/callee/key validation and its corruption controls.
        body_report, _, _ = v['measure'](first,captured)
        binary=(Path(d)/'first/release/chain_ext_probe').read_bytes()
        binary2=(Path(d)/'second/release/chain_ext_probe').read_bytes()
        require(binary==binary2, 'two-build ELF identity')
        syms=v['symbols'](binary,sections(binary))
        starts=[next(va for va,(sym,size) in syms.items() if 'chain_ext_probe4'+name in sym) for name,*_ in windows]
        tr=inspect(target,[s for _,s,*_ in windows]); sr=inspect(binary,starts)
        measurements=[]
        for i,(t,s) in enumerate(zip(tr,sr)):
            fr=diff(bytes.fromhex(t['fde_hex']),bytes.fromhex(s['fde_hex']),[(4,8),(17,4)])
            cr=diff(bytes.fromhex(t['cie_hex']),bytes.fromhex(s['cie_hex']),[(19,4)])
            lr=diff(bytes.fromhex(t['lsda_hex']),bytes.fromhex(s['lsda_hex']))
            require(fr['normalized_equal'] and cr['normalized_equal'] and lr['raw_equal'], 'unwind agreement')
            require(t['fde']['end']-t['fde']['start']==s['fde']['end']-s['fde']['start']==968, 'range')
            require('rust_eh_personality' in syms[s['personality_va']][0], 'compiled personality symbol')
            body=json.loads(body_report)['windows'][i]
            measurements.append(dict(registry_id=selected[i],target=t,compiled=s,
                compiled_symbol=syms[starts[i]][0], compiled_personality_symbol=syms[s['personality_va']][0],
                body_binding=body, fde_comparison=fr, cie_comparison=cr, lsda_comparison=lr,
                controls_rejected=controls(t,s)))
    paths=[OLD/'probe/Cargo.toml',OLD/'probe/Cargo.lock',OLD/'probe/src/main.rs',OLD/'verify.py',ROOT/'tools/elf_index.py',ROOT/'tools/fde_extents.py',ROOT/'tools/byte_progress.py']
    versions={tool:subprocess.check_output(cmd,text=True).strip() for tool,cmd in [
        ('rustc',['rustc','+1.95.0','-vV']),('cargo',['cargo','+1.95.0','--version']),
        ('readelf',['readelf','--version']),('cc',['cc','--version'])]}
    report=dict(target_sha256=H(target),component='l1-shared',
        versions=versions, python=sys.version.split()[0], source_hashes={str(p.relative_to(ROOT)):H(p.read_bytes()) for p in paths},
        build_command=v['build'].__globals__['CARGO']+['--manifest-path',str((OLD/'probe/Cargo.toml').relative_to(ROOT)),'--target-dir','<temporary packet directory>/first or second'],
        builds=2, two_build_elf_equal=True, compiled_elf_sha256=H(binary),
        summary=dict(functions=3, fde_raw_equal=0, fde_normalized_equal=3, shared_cies=1,
                     cie_raw_equal=0, cie_normalized_equal=1, lsda_raw_equal=3,
                     unique_fde_bytes=252, unique_cie_bytes=32, lsda_payload_bytes=183, lsda_padding_bytes=9),
        measurements=measurements)
    text=json.dumps(report,indent=2)+'\n'
    if '--write' in sys.argv:
        (HERE/'measurements.json').write_text(text, encoding="utf-8")
    else:
        require(json.loads((HERE/'measurements.json').read_text(encoding="utf-8"))==report, 'committed measurements drift')
    print(json.dumps(report['summary'],sort_keys=True))
    print('PASS: two fresh builds; body/callee/key bindings; 18 unwind corruption controls plus original body controls')

if __name__ == '__main__':
    main()
