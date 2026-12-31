"""The previously uncovered FDE reached by 0x5824812. No registry update."""
import argparse
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from replay import HERE, ROOT, WI, h, three, sha, check

START = 0x57dbf80
FIELDS = [
    (32, 9, '_rjem_sdallocx', 0x64df4a0),
    (41, 4, '6Parent', 0x57e26f0),
    (76, 9, '9drop_slow', 0x64e4cb8),
    (162, 9, '_rjem_sdallocx', 0x64df4a0),
    (190, 4, '3Vec', 0x57e36f0),
    (198, 9, 'panic_in_cleanup', 0x64df4c0),
    (237, 9, '_rjem_sdallocx', 0x64df4a0),
    (245, 4, '_Unwind_Resume', 0x63f0a50),
    (300, 9, 'panic_in_cleanup', 0x64df4c0),
]


def build(out, probe):
    s = (WI/'RE-008-node115-consensus-writer-depth/cleanup.rs').read_text()
    s = s.split('#[repr(C)]\npub struct Envelope')[0]
    s = s.replace('tikv_jemallocator::Jemalloc', 'jem_shim::JemShim')
    (out/'probe.rs').write_text(s+(HERE/'payload.rs').read_text())
    shutil.copyfile(h.tc['JEM'], out/'jem_shim.rs')
    shutil.copyfile(HERE/'arc.rs', out/'arc.rs')
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
    for lib, edition in [('jem_shim', '2024'), ('arc', '2021')]:
        subprocess.run(flags+['--edition='+edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
                              '-Ccodegen-units=1', lib+'.rs'], cwd=out, check=True)
    extra = ['-Cllvm-args=-disable-phi-elim-edge-splitting'] if probe else []
    subprocess.run(flags+['--edition=2021', '--extern', 'jem_shim=libjem_shim.rlib',
                          '--extern', 'arc=libarc.rlib', '-Clto=thin', '-Ccodegen-units=4',
                          *extra, '--emit=obj', 'probe.rs'], cwd=out, check=True)
    found, = [u for u in h.frame['collect_objs'](out) if '7Payload' in u[2] and 'drop_in_place' in u[2]]
    return found


def measure(t, probe=True):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        obj, idx, symbol = build(Path(tmp), probe)
    b = obj.section(idx)
    f = t.fdes[START]
    check(f['fde'] == t.table[START] and f['range'] == len(b) == 304, 'drop extent')
    z = t.body(START, len(b))
    ins = h.decode(z)
    refs = [pc+i.size-4 for pc, i in ins.items() if 'rip' in i.op_str or
            (i.mnemonic == 'call' and i.imm_size == 4)]
    check([START+pc for pc, i in ins.items() if i.mnemonic == 'call' and i.op_str == 'r13']
          == [0x57dbff9, 0x57dc0a5], 'shared Arc release')
    rels = list(h.bundle['relocations'](obj, idx))
    for pos, r, (off, kind, role, dest) in zip(refs, rels, FIELDS, strict=True):
        check((r['offset'], r['type'], r['addend'], pos) == (off, kind, -4, off)
              and role in r['symbol'] and b[off:off+4] == bytes(4), 'field')
        r['destination'] = hex(dest)
    result = h.compare(b, z, rels)
    check(result['relocation_qualified'] == probe, 'qualification')
    if probe:
        check(three['check_body'](START, b, z, rels) == result, 'bindings')
    return dict(start=hex(START), size=len(b), fde=hex(f['fde']), symbol=symbol,
                sha256=sha(b), target_sha256=sha(z), relocations=rels,
                **h.frame['extract_frame'](obj, idx), **result), b


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'target digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    caller = 0x5824570
    call = h.decode(t.body(caller, t.fdes[caller]['range']))[0x5824812-caller]
    check(call.mnemonic == 'call' and caller+call.operands[0].imm == START, 'caller')
    got = h.bundle['bindings'](t)
    slot, = [r for r in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if r[0] == 0x64e4cb8]
    check(slot == (0x64e4cb8, 8, 0x5a8e7c0), 'Arc binding')
    row, b = measure(t)
    check((row, b) == measure(t), 'repeat')
    other, bad = measure(t, False)
    row['offset'], other['offset'] = 0, len(b)
    report = dict(target=dict(path=h.TARGET, sha256=h.SHA), got=got, arc=slot,
                  site='0x5824812', instruction=call.bytes.hex(), windows=1, rows=[row], negative=other)
    print('unwind', h.frame['verify_records'](report, t))
    for r in (row, other):
        print(r['start'], 'raw', r['raw_equal_bytes'], '/', len(b), 'outside fields',
              r['equal_non_relocation_bytes'], '/', r['non_relocation_bytes'],
              'qualified', r['relocation_qualified'])
    three['controls'](t, row, b)
    print('rejected 304 bit flips, truncation, changed CFA, extent and LSDA')
    for name, content in [('release.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('release.bin', b+bad)]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, 'drift '+name)
        print(sha(content), name)


if __name__ == '__main__':
    main()
