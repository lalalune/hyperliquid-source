"""RE-005 #3929. Concrete header reader with the address read imported at ThinLTO."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WI = ROOT/'research/work-items'
sys.path.insert(0, str(WI/'RE-005-node115-serialization-header-pair'))
from split import h, three, sha, check, LOW


def concrete(text):
    # Specialize the generic header method at the same type used by its caller.
    edits = [
        ('pub address: Addr,', 'pub address: Address,'),
        ('impl Decode for BlockHeader {', 'impl BlockHeader {'),
        ('fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {\n                    Ok(Self {',
         'pub fn decode(d: &mut DecoderImpl<SliceReader, Configuration>) -> Result<Self, DecodeError> {\n                    Ok(Self {'),
        ('address: Decode::decode(d)?,', 'address: Address(wire::address(d)?),'),
        ('BlockHeader::decode::<DecoderImpl<SliceReader, Configuration>>', 'BlockHeader::decode'),
        ('fn main()', '#[inline(never)] pub fn roots()'),
        ('            impl BlockHeader {\n', '            impl BlockHeader {\n'
         '                #[inline(never)] pub fn tail_probe(a: u64) -> u64 { std::hint::black_box(a).wrapping_mul(3) }\n'),
        ('#[inline(never)] pub fn roots() {\n', '#[inline(never)] pub fn roots() {\n'
         '    std::hint::black_box(consensus::client_block::BlockHeader::tail_probe as fn(u64) -> u64);\n'),
    ]
    for old, new in edits:
        check(text.count(old) == 1, 'specialization input '+old)
        text = text.replace(old, new)
    return text


def build(out, negative=False):
    flags, libs, opts = h.prepare(out, False)
    check(not opts, 'lower configuration')
    node = out/'node.rs'
    node.write_text(concrete(node.read_text()))
    (out/'main.rs').write_text('fn main() { node::roots() }\n')
    shutil.copyfile(HERE/'wire.rs', out/'wire.rs')
    common = flags+['--edition=2021', *libs]
    rlib = ['-Cembed-bitcode=yes', '--crate-type=rlib', '-Crelocation-model=pie']
    subprocess.run(common+rlib+['-Ccodegen-units=1', 'wire.rs'], cwd=out, check=True)
    common += ['--extern', 'wire=libwire.rlib']
    extra = ['-Cllvm-args=-simplifycfg-sink-common=false'] if negative else []
    subprocess.run(common+rlib+['-Ccodegen-units=16', *extra, 'node.rs'], cwd=out, check=True)
    subprocess.run(common+['-Ccodegen-units=4', '--extern', 'node=libnode.rlib', '-Ldependency=.',
                           '-Clto=thin', '-Csave-temps', '--emit=link',
                           '-Cllvm-args=-max-phi-entries-increase-after-removing-empty-block=0',
                           'main.rs'], cwd=out, check=True)
    funcs = list(h.frame['collect_objs'](out))
    found, = [u for u in funcs if '11BlockHeader6decode' in u[2]]
    return funcs, *found


def measure(t, negative=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        row, b = h.measure(t, LOW, build(Path(tmp), negative))
    check(len(b) == row['target_size'] == 1697, 'extent')
    rels = row.pop('fields')
    for r in rels:
        r['destination'] = r.pop('dest')
        check(LOW+r['object_pc'] == int(r['target_pc'], 16), 'reference alignment')
    z = t.body(LOW, len(b))
    result = h.compare(b, z, rels)
    check(result['relocation_qualified'] != negative, 'qualification changed')
    if not negative:
        check(three['check_body'](LOW, b, z, rels) == result, 'bindings')
    row.update(row.pop('frame'))
    row.update(relocations=rels, **result)
    return row, b


def register(row, blob):
    from vaults_registry_i3925 import load, upsert_windows
    source = str((HERE/'bodies.bin').relative_to(ROOT))
    evidence = str((HERE/'records.json').relative_to(ROOT))
    key = 'node115-re005-codec-2cdc130'
    end = LOW+row['size']
    check(row['start'] == hex(LOW) and row['relocation_qualified'], 'positive only')
    check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and LOW < w['end']
                  for w in load()['windows']), 'overlap')
    entry = dict(id=key, component='serialization', target='node115', start=LOW, end=end,
                 label='bincode_fork BlockHeader decoder with inline address (0x2cdc130)',
                 source_kind='first-party clean-room rebuild',
                 boundary_basis='Complete #115 FDE, caller, CIE, CFA and LSDA verified, rustc 1.95.0',
                 target_body_sha256=row['target_sha256'], evidence=evidence,
                 source=dict(path=source, encoding='binary', offset=0,
                             length=row['size'], body_sha256=row['sha256']),
                 relocations=dict(path=evidence, pointer=['rows', 0, 'relocations']))
    print('replaced, added', upsert_windows([entry], 'research/byte-windows/fp-serialization.json',
                                           {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'target')
    t = h.frame['Target'](data)
    print('Linux x86-64 node #115', h.SHA)
    row, b = measure(t)
    check((row, b) == measure(t), 'repeat build')
    other, bad = measure(t, True)
    row['offset'], other['offset'] = 0, len(b)
    report = dict(target=dict(path=h.TARGET, sha256=h.SHA), got=h.bundle['bindings'](t),
                  windows=1, rows=[row], negative=other)
    print('unwind', h.frame['verify_records'](report, t))
    for r in (row, other):
        print(r['start'], 'raw', r['raw_equal_bytes'], '/', len(b), 'outside fields',
              r['equal_non_relocation_bytes'], '/', r['non_relocation_bytes'],
              'qualified', r['relocation_qualified'])
    for key, x in row['helpers'].items():
        print(key, x['target'], x['size'], x['target_size'], x.get('relocation_qualified'))
    h.controls(t, LOW, row)
    three['controls'](t, row, b)
    print('rejected 1697 bit flips, truncation, changed CFA, extent, LSDA, tag and cleanup redirect')
    blob = b+bad
    for name, content in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name+' drift')
        print(sha(content), name)
    if args.register:
        register(row, blob)


if __name__ == '__main__':
    main()
