"""RE-001 #3906. Run from repository root. Only the locally built Rust runs."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('run without -O')
packet = Path(__file__).resolve().parent
prior = packet.parent / 'RE-002-tls-override-call'
crate = Path('src/hyper-tls-fork')
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path('artifacts/node/115/hl-node').read_bytes()
if not (sha(node) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-001 #3906 node115', sha(node), 'python3', packet.relative_to(Path.cwd()) / 'verify.py')
elf = ELFFile(io.BytesIO(node))
sections = [elf.get_section_by_name(s) for s in ('.text', '.eh_frame', '.rodata')]


def read(a, n):
    s, = [s for s in sections if s['sh_addr'] <= a and a+n <= s['sh_addr']+s.data_size]
    i = a-s['sh_addr']+s['sh_offset']
    return node[i:i+n]


def dest(b, a, off):
    return a + off + 4 + struct.unpack_from('<i', b, off)[0]


frames = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    start, end, _, _, fde, cie, *_ = line.split('\t')
    frames[int(start, 16)] = tuple(int(v, 16) for v in (end, fde, cie))
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
code = {}


def body(a):
    end, f, cie = frames[a]
    size, back, delta, span = struct.unpack('<IIiI', read(f, 16))
    if not (size >= 13 and f+4-back == cie and read(cie+4, 4) == bytes(4)):
        raise AssertionError()
    if not (f+8+delta == a and a+span == end):
        raise AssertionError()
    b = read(a, span)
    ins = list(cs.disasm(b, a))
    if not (sum(i.size for i in ins) == span):
        raise AssertionError()
    starts = {i.address for i in ins}
    jumps = [i.operands[0].imm for i in ins if i.group(CS_GRP_JUMP)
             and i.operands[0].type == CS_OP_IMM]
    if not (set(jumps) <= starts):
        raise AssertionError()
    code.update({i.address: i for i in ins})
    print(f'FDE {f:x} {a:x}..{end:x} ins={len(ins)} direct_branches={len(jumps)}', sha(b))
    return b


def show(*sites):
    for site in sites:
        i = code[site]
        print(f'{site:x}', i.bytes.hex(), i.mnemonic, i.op_str)


def compare(a, src, fields, target):
    if not (len(src) == len(target)):
        raise AssertionError()
    mask = set()
    for off, kind, addend in fields:
        if not (kind in (2, 4, 9) and addend == -4 and src[off:off+4] == bytes(4)):
            raise AssertionError()
        mask.update(range(off, off+4))
    if not (len(mask) == 4*len(fields)):
        raise AssertionError()
    diffs = {j for j, (x, y) in enumerate(zip(src, target)) if x != y}
    if not (diffs <= mask):
        raise AssertionError()
    print(f'{a:x} source={sha(src)} raw={len(src)-len(diffs)}/{len(src)} fixed={len(src)-len(mask)}',
          'diff_hex=' + ','.join(f'{j:x}' for j in sorted(diffs)))
    return len(diffs)


caller = 0x294f1a0
host, trim, split, search = 0x2e4e6f0, 0x25fa6e0, 0x2e4e1a0, 0x2e4de80
parent = body(0x2cebae0)
if not (code[0x2cebba3].mnemonic == 'call' and code[0x2cebba3].operands[0].imm == caller):
    raise AssertionError()
target = body(caller)
poll = body(0x294f520)
helpers = {a: body(a) for a in (host, trim, split, search)}
records = (prior / 'records.json').read_bytes()
blob = (prior / 'override.bin').read_bytes()
if not (sha(records) == '0b9abcf5ff65fca9281a0179e9001fa11e65999eada131d8b46d2f5ec472d1b2'):
    raise AssertionError()
if not (sha(blob) == 'a713916cfdd7944bde0776cb4145e704f0e19d66f7804e7660517a13776dda9f'):
    raise AssertionError()
row, = [r for r in json.loads(records)['records'] if r['mode'] == 'override' and r['start'] == caller]
src = blob[row['source_offset']:][:row['source_length']]
if not (sha(src) == row['source_body_sha256'] and sha(target) == row['target_body_sha256']):
    raise AssertionError()
fields = [(r['offset'], r['kind'], r['addend']) for r in row['relocations']]
if not (compare(caller, src, fields, target) == 113):
    raise AssertionError()
symbols = {r['offset']: r['symbol'] for r in row['relocations']}
if not ('authority4host' in symbols[70] and 'trim_matches' in symbols[259]):
    raise AssertionError()
if not (symbols[327] == symbols[667] == 'memcpy'):
    raise AssertionError()
rela = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}


def relative(slot):
    r = rela[slot]
    if not (r['r_info_type'] == 8):
        raise AssertionError()
    return r['r_addend']


slot = dest(target, caller, 70)
if not (slot == 0x64e12a8 and relative(slot) == host):
    raise AssertionError()
if not (dest(target, caller, 259) == trim):
    raise AssertionError()
copy = dest(target, caller, 327)
if not (copy == dest(target, caller, 667) and rela[copy]['r_info_type'] == 6):
    raise AssertionError()
if not (elf.get_section_by_name('.dynsym').get_symbol(rela[copy]['r_info_sym']).name == 'memcpy'):
    raise AssertionError()
table = dest(target, caller, 674)
if not (relative(table+24) == 0x294f520):
    raise AssertionError()
if not (0x5ffe78 + struct.unpack('<i', read(0x5ffe78, 4))[0] == 0x294f54e):
    raise AssertionError()


def path(*points):
    # Check reachability in order, treating calls as returning. Stop at indirect jumps.
    for start, end in zip(points, points[1:]):
        todo, seen = [start], set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            if pc == end:
                break
            ins = code[pc]
            if ins.group(CS_GRP_JUMP) and ins.operands[0].type == CS_OP_IMM:
                todo.append(ins.operands[0].imm)
            if ins.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
                todo.append(pc+ins.size)
        if not (end in seen):
            raise AssertionError((hex(start), hex(end)))


path(caller, 0x294f22c, 0x294f1e4, 0x294f2a2, 0x294f2e5, 0x294f402, 0x294f439, 0x294f43f)
path(0x294f54e, 0x294f574, 0x294f7b7, 0x294f7c5, 0x294f7c9, 0x294f800, 0x294f804)
for site, expected in [(0x294f3ec, 0x90), (0x294f407, 0x60), (0x294f40c, 0x68),
                       (0x294f42c, 0x58), (0x294f7b7, 0x38), (0x294f7c5, 8),
                       (0x294f7c9, 16), (0x294f800, 0x68), (0x294f804, 0x70)]:
    if not (code[site].disp == expected):
        raise AssertionError()
print(f'host GOT={slot:x}->{host:x} trim={trim:x} memcpy={copy:x} poll={table:x}+24->294f520')
show(0x2cebba3, 0x294f22c, 0x294f1d3, 0x294f1da, 0x294f1e0, 0x294f1e4,
     0x294f1ea, 0x294f1ed, 0x294f1f0, 0x294f2a2, 0x294f2a7, 0x294f2c4,
     0x294f2d9, 0x294f2df, 0x294f2e2, 0x294f2e5, 0x294f3ec, 0x294f402,
     0x294f407, 0x294f40c, 0x294f411, 0x294f42c, 0x294f431, 0x294f439,
     0x294f43f, 0x294f53a, 0x294f53e, 0x294f54e, 0x294f574, 0x294f7b7,
     0x294f7bb, 0x294f7c5, 0x294f7c9, 0x294f800, 0x294f804, 0x2e4e722,
     0x2e4e748, 0x2e4e762, 0x2e4e786, 0x2e4e79d, 0x2e4e803, 0x2e4e823)

# Reject a corrupted copy of the dynamic relocation, leaving all .text bytes intact.
def bind_host(record):
    addr, info, referent = struct.unpack('<QQq', record)
    if (addr, info, referent) != (slot, 8, host):
        raise ValueError('authority::host binding')


dyn = elf.get_section_by_name('.rela.dyn')
off, = [k for k, r in enumerate(dyn.iter_relocations()) if r['r_offset'] == slot]
record = bytearray(dyn.data()[24*off:24*off+24])
bind_host(record)
record[16] ^= 1
try:
    bind_host(record)
except ValueError:
    print('CONTROL corrupt RELATIVE addend (host+1), unchanged caller comparison: rejected')
else:
    raise AssertionError('accepted corrupt host slot')

cache = Path(os.getenv('CARGO_HOME', Path.home()/'.cargo')) / 'registry/cache'
archive = next(cache.glob('*/http-0.2.12.crate')).read_bytes()
if not (sha(archive) == '601cbb57e577e2f5ef5be8e7b83f0f63994f25aa94d673e54a92d5c516d101f1'):
    raise AssertionError()
with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
    authority = tar.extractfile('http-0.2.12/src/uri/authority.rs').read().decode()
start = authority.index('fn host(auth:')
public = 'pub ' + authority[start:authority.index('\n}', start)+2]
client = (crate / 'src/client.rs').read_text()
# Independently compiled bracket step. The running Rust reconstruction
# receives a host that Uri::parse has already separated from userinfo and brackets.
expr = "host.trim_matches(|c| c == '[' || c == ']')"
print('http-0.2.12', sha(archive), 'bracket expression', expr)
rust = ['rustc', '+1.95.0', '--edition=2021', '-O', '-C', 'overflow-checks=yes']
print(subprocess.check_output(rust[:2]+['-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as folder:
    tmp = Path(folder).resolve()
    (tmp/'oracle.rs').write_text(public + '\npub fn trim(host: &str) -> &str { '+expr+' }\n')
    subprocess.run(rust+['--crate-type=lib', '--emit=obj,link', 'oracle.rs'], cwd=tmp, check=True)
    obj = ELFFile(io.BytesIO((tmp/'oracle.o').read_bytes()))
    for name, a, expected in [('4host17', host, 72), ('4trim17', trim, 0),
                              ('9next_back17', split, 20), ('10next_match', search, None)]:
        section, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and name in s.name]
        b = section.data()
        rel = obj.get_section_by_name('.rela'+section.name)
        fields = []
        for r in rel.iter_relocations() if rel else ():
            fields.append((r['r_offset'], r['r_info_type'], r['r_addend']))
            if a == host and r['r_info_type'] == 4:
                sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                label = obj.get_section(sym['st_shndx']).name
                endpoint = dest(helpers[a], a, r['r_offset'])
                if not ('9next_back' in label and endpoint == split or
                        '10next_match' in label and endpoint == search):
                    raise AssertionError()
                print(f'PLT32 +{r["r_offset"]:x} -> {endpoint:x}')
        print(name, 'hex='+b.hex(), 'rela(offset,type,addend)=', fields)
        if expected is None:
            print('OPEN next_match local/target lengths', len(b), len(helpers[a]))
            continue
        if not (compare(a, b, fields, helpers[a]) == expected):
            raise AssertionError()

    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp), CARGO_BUILD_JOBS='2')
    args = ['cargo', '+1.95.0', 'test', '--offline', '--locked', '--manifest-path',
            str(crate/'Cargo.toml'), '--', '--test-threads=1']
    # Re-run current unit tests against the base implementation in scratch.
    old = subprocess.check_output(['git', 'show',
        '00efe93c37332eb1bddaae5e4ee298a6e3a2415a:src/hyper-tls-fork/src/client.rs'], text=True)
    marker = '#[cfg(test)]'
    (tmp/'client.rs').write_text(old.split(marker)[0] + marker + client.split(marker)[1])
    (tmp/'lib.rs').write_bytes((crate/'src/lib.rs').read_bytes())
    subprocess.run(args[:3]+['--no-run']+args[3:-2], env=env, check=True)
    hyper, = (tmp/'debug/deps').glob('libhyper_fork-*.rlib')
    # Pair the historical client with its own Uri parser for the negative run.
    old_hyper = tmp/'original'
    for path in ('lib.rs', 'client/mod.rs', 'client/connect/mod.rs', 'client/connect/http.rs'):
        target = old_hyper/path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(subprocess.check_output(['git', 'show',
            '00efe93c37332eb1bddaae5e4ee298a6e3a2415a:src/hyper-fork/src/'+path]))
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib',
                    '--crate-name=hyper_fork', 'lib.rs'], cwd=old_hyper, check=True)
    subprocess.run(rust+['--test', 'lib.rs', '--extern',
                         'hyper_fork='+str(old_hyper/'libhyper_fork.rlib'),
                         '-o', 'before'], cwd=tmp, check=True)
    red = subprocess.run([tmp/'before', '--test-threads=1'], stdout=subprocess.PIPE, text=True)
    failed = [line for line in red.stdout.splitlines() if line.endswith(' ... FAILED')]
    if not (red.returncode != 0 and len(failed) == 2 and all('tls_host_' in line for line in failed)):
        raise AssertionError()
    print('base 00efe93c37 with new tests', *failed, sep='\n')
    run = subprocess.run(args, env=env, stdout=subprocess.PIPE, text=True, check=True)
    tests = [line for line in run.stdout.splitlines() if line.startswith('test client::')]
    if not (len(tests) >= 6 and all(line.endswith(' ... ok') for line in tests)):
        raise AssertionError()
    print(*tests, sep='\n')
    deps = tmp/'debug/deps'
    lib, = deps.glob('libhyper_tls_fork-*.rlib')
    (tmp/'check.rs').write_text(r'''
use hyper_tls_fork::{hyper_fork::Uri, HttpsConnector, ConnectionRoute};
fn main() {
    let mut connector = HttpsConnector::new();
    connector.https_only(true);
    for authority in ["Example.test", "demo@Example.test", "@Example.test:443",
                      "demo@Example.test:8443", "demo%40x@local:0", "local:65535",
                      "[::1]", "[::1]:443", "demo@[2001:db8::1]:443"] {
        let uri = Uri::parse(format!("https://{authority}/a@b?x=@")).unwrap();
        let ConnectionRoute::Tls {host, ..} = connector.plan_route(&uri, vec![]).unwrap()
            else { panic!("not TLS") };
        let expected = oracle::trim(oracle::host(authority));
        assert_eq!(host, expected);
        println!("authority={authority} local={host} rebuilt={expected}");
    }
}
''')
    subprocess.run(rust+['check.rs', '-L', 'dependency='+str(deps), '--extern',
                         'hyper_tls_fork='+str(lib), '--extern', 'oracle=liboracle.rlib'],
                   cwd=tmp, check=True)
    print(subprocess.check_output([tmp/'check'], text=True), end='')
