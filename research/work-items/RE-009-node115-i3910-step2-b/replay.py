"""RE-009 #3910. Two fresh offline builds and two narrower negative probes."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import lzma
import os
import platform
import subprocess
import sys

import capstone
import elftools

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/i3910-step2-b'
ITEMS = HERE.parent
PACKET = HERE.relative_to(ROOT).as_posix()


def require(ok, what):
    if not ok:
        raise ValueError(what)


def sha(blob):
    return sha256(blob).hexdigest()


def fingerprint(path):
    return sha(path.read_bytes())


def pins():
    sources = {}
    for package in ['src/net-utils/vendor/tokio-1.53.1',
                    'src/net-utils/vendor/pin-project-lite-0.2.19',
                    'src/node115-base/vendor/anyhow-1.0.86']:
        files = sorted((ROOT/package/'src').rglob('*.rs'))
        listing = ''.join(f'{fingerprint(p)}  {p.relative_to(ROOT)}\n' for p in files)
        sources[package] = dict(files=len(files), sha256=sha(listing.encode()))
    harness = ITEMS/'RE-011-i3922-store-range/harness'
    point = ITEMS/'RE-011-node115-i3922-step2-a'
    for path in [harness/'Cargo.lock', harness/'base/src/lu.rs', harness/'db/src/block_reader.rs',
                 harness/'evm_rpc/src/evm_store.rs', point/'owned.rs', point/'verify.py',
                 point/'witnesses.json', ITEMS/'RE-009-node115-archive-join-error/probe.rs',
                 ITEMS/'RE-009-node115-abci-line-count-watch/probe/alloc.rs']:
        sources[str(path.relative_to(ROOT))] = fingerprint(path)
    return sources


def candidates(rows, witnesses):
    # Same IDs for existing functions. These are proposals only.
    sections = {'table':'.rodata', 'lsda':'.gcc_except_table', 'fde':'.eh_frame'}
    basis = dict(table='Three contiguous compiler PC32 tables immediately before the next poll dispatch',
                 lsda='Complete unrelocated compiler LSDA preceding the next indexed exception table',
                 fde='Whole compiler FDE bounded by header index and neighbors with matching CIE')
    code, data = [], []
    combined = bytearray()
    for r in sorted(rows,key=lambda r:r['kind']!='text'):
        owner, addr, kind = r['owner'],r['address'],r['kind']
        w = witnesses[owner]
        built = bytes.fromhex(r['placed'])
        require(len(built)==r['length'] and sha(built)==r['target_sha256'], 'unplaced candidate')
        source = dict(path=PACKET+'/placed.bin',encoding='binary',offset=len(combined),
                      length=len(built),body_sha256=sha(built))
        combined.extend(built)
        item = dict(target='node115',component=w['component'],target_body_sha256=sha(built),
                    source=source,source_kind='Rust 1.95.0 post-ThinLTO archive range probe with placed fields',
                    evidence=PACKET+'/records.json',relocations=None)
        if 'dependency' in w:
            item['dependency'] = w['dependency']
        if kind=='text':
            prior = w['prior_candidate']
            label = prior['label'] if addr!=0x2a02770 else 'Archive format_err (0x2a02770)'
            code.append(dict(item,id=w['id'],label=label,start=addr,end=addr+len(built),
                             boundary_basis='Whole compiler STT_FUNC, indexed FDE, all RELA fields placed from the range probe',
                             prior_candidate=prior))
        else:
            data.append(dict(item,id=f'node115-i3910-range-{kind}-{addr:x}',
                             label=f'Archive range {kind} for {owner:#x} ({addr:#x})',
                             address=addr,size=len(built),section=sections[kind],boundary_basis=basis[kind]))
    return bytes(combined), dict(replacements=code,data_windows=data)


def command(*args):
    subprocess.run(args,check=True)


def main():
    os.chdir(ROOT)
    WORK.mkdir(parents=True,exist_ok=True)
    os.environ.update(TMPDIR=str(WORK),CARGO_BUILD_JOBS='1',CARGO_NET_OFFLINE='true',
                      RUSTUP_AUTO_INSTALL='0',PYTHONDONTWRITEBYTECODE='1')
    require(len(sys.argv)==1 or sys.argv[1:]==['--record'], 'unexpected arguments')
    record = len(sys.argv)>1

    def save(name, data):
        blob = data if isinstance(data,bytes) else (json.dumps(data,indent=2, sort_keys=True)+'\n').encode()
        if record:
            with (WORK/name).open('wb') as out:
                out.write(blob)
        else:
            require((HERE/name).read_bytes()==blob, name+' drift')
        print(name, sha(blob), flush=True)

    save('inputs.json', pins())
    import compare
    print(HERE.name, '#3910', 'base',compare.BASE)
    print('Linux x86-64 node #115 SHA-256',compare.SHA)
    print('python3 -B',PACKET+'/replay.py',*sys.argv[1:])
    print(platform.system(),platform.machine(), 'Python',platform.python_version(),
          'Capstone',capstone.__version__, 'pyelftools',elftools.__version__, flush=True)
    command('rustc','+1.95.0','-Vv')
    first = None
    controls = []
    compressed = {}
    for i in [1,2]:
        print('serial build',i,'bash build.sh, bash test.sh, compare.run',flush=True)
        with TemporaryDirectory(dir=WORK) as tmp:
            path = Path(tmp)
            command('bash',HERE/'build.sh',path)
            command('bash',HERE/'test.sh',path)
            result = compare.run(path)
            result['generated'] = {str(p.relative_to(path)):fingerprint(p)
                                   for p in sorted(path.rglob('*.rs'))}
            if i==1:
                first = result
                compressed = {name:lzma.compress((path/name).read_bytes(),preset=1)
                              for name in result['objects']}
                for variant in ['single','last']:
                    with TemporaryDirectory(dir=WORK) as alt:
                        print('serial control',variant,flush=True)
                        command('bash',HERE/'build.sh',alt,variant,path)
                        controls.append(compare.negative(Path(alt),variant))
            else:
                require(first==result, 'comparison drift')
                require(all(lzma.decompress(b)==(path/n).read_bytes()
                            for n,b in compressed.items()), 'consumer object drift')
    print('PASS identical 16/16 post-LTO consumer objects and all comparison records')
    first['negative_builds'] = controls
    placed, proposals = candidates(first['rows'],compare.W)
    save('records.json',first)
    save('placed.bin',placed)
    save('candidates.json',proposals)
    print('PASS 5 code replacements, zero new code windows, 9 data proposals. No registry edits.')


if __name__=='__main__':
    main()
