"""RE-002 #3929. Run from the repository root with Python 3.11+."""
import os
import struct
import subprocess
import tempfile
import tomllib
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_AC_READ
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RSI, X86_REG_ESI
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).parent
prior = packet.parent / 'RE-009-node115-ed25519-consensus-verify'
vendor = Path('src/node115-db/vendor')
vc = vendor / 'version_check-0.9.5'
ga = vendor / 'generic-array-0.14.9'
tn = Path('src/node115-l1-block-number-precompile/vendor/typenum-1.20.1')
node = Path('artifacts/node/115/hl-node')
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def digest(data):
    return sha256(data).hexdigest()


def decode(data, addr):
    ins = list(md.disasm(data, addr))
    assert sum(i.size for i in ins) == len(data)
    return ins


def body(addr, length, fde):
    field = fde + 8
    delta, size = struct.unpack_from('<iI', raw, field)
    assert (field + delta, size) == (addr, length)
    assert text_start <= addr and addr + length <= text_end
    return raw[addr-bias:addr-bias+length]


def lanes(ins, base, origin):
    # Track byte labels instead of concrete words, including load/store ordering.
    mem = list(range(64))
    regs = {}
    assert len(ins) == 24
    for i in ins:
        if i.mnemonic == 'bswap':
            r, = i.operands
            assert r.size == 8 and r.reg in regs
            regs[r.reg].reverse()
            continue
        assert i.mnemonic == 'mov'
        a, b = i.operands
        load = a.type == X86_OP_REG
        r, m = (a, b) if load else (b, a)
        assert r.type == X86_OP_REG and m.type == X86_OP_MEM
        assert r.size == m.size == 8 and not m.mem.index and not m.mem.segment
        assert i.reg_name(m.mem.base) == base
        k = m.mem.disp - origin
        assert k in range(0, 64, 8)
        if load:
            regs[r.reg] = mem[k:k+8]
        else:
            mem[k:k+8] = regs[r.reg]
    assert mem == [x ^ 7 for x in range(64)]
    return mem


def reads(data):
    spans = []
    for i in decode(data, 0x168fc40):
        if i.address == 0x168fe33:
            assert (i.mnemonic, i.op_str) == ('mov', 'rsi, r14')
            break
        assert not i.mnemonic.startswith(('j', 'call', 'ret'))
        assert not {X86_REG_RSI, X86_REG_ESI}.intersection(i.regs_access()[1])
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSI:
                assert op.access == CS_AC_READ and not op.mem.index and not op.mem.segment
                spans.append((op.mem.disp, op.size))
    else:
        raise AssertionError('missing end of input live range')
    offsets = sorted(x for k, n in spans for x in range(k, k+n))
    if offsets != list(range(64)):
        raise ValueError('input footprint')
    return spans


raw = node.read_bytes()
assert digest(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest(raw))
with node.open('rb') as stream:
    elf = ELFFile(stream)
    assert elf['e_machine'] == 'EM_X86_64'
    section = elf.get_section_by_name('.text')
    text_start = section['sh_addr']
    text_end = text_start + section['sh_size']
    bias = text_start - section['sh_offset']
    eh = elf.get_section_by_name('.eh_frame')
    assert eh['sh_offset'] == eh['sh_addr'] <= 0xcc45b8 < 0xfe02b4 < eh['sh_addr'] + eh['sh_size']

caller = body(0x169bd50, 467, 0xcc5330)
body(0x5c5f540, 298, 0xfe02b4)
consumer = body(0x168fc40, 624, 0xcc45b8)
rebuilt = (prior / 'rebuilt.bin').read_bytes()[550:]
assert digest(caller) == '369f4e13d807646e163c149ac731b32c388ca41bc1829259ab79a8a8449bfdf1'
assert digest(rebuilt) == '2422d04efc847d809a4e982a34ddb0f723fbf16c8894af97756f5247b8256e9c'
diff = [k for k, (a, b) in enumerate(zip(caller, rebuilt)) if a != b]
assert diff == [k+j for k in (105,164,194,283,408,427,445) for j in range(4)]
print('169bd50 target', digest(caller), 'prior', digest(rebuilt))
print('raw 439/467 differing offsets', *diff)
seq = [i for i in decode(caller, 0x169bd50) if 0x169be54 <= i.address < 0x169beec]
assert [(i.mnemonic, i.op_str) for i in seq[:7]+seq[-4:]] == [
    ('lea','r15, [rsp + 0x20]'), ('mov','edx, 0xe0'), ('mov','rdi, r15'),
    ('mov','rsi, r13'), ('call','r14'), ('mov','rdi, r15'), ('call','0x5c5f540'),
    ('lea','r15, [rsp + 0x120]'), ('lea','rsi, [rsp + 0x20]'),
    ('mov','rdi, r15'), ('call','0x168fc40')]
mapping = lanes(seq[7:-4], 'rsp', 32)
print('169be54..169beec', caller[0x104:0x19c].hex())
print('169be6a -> 5c5f540 RDI=rsp+32; 169bee7 -> 168fc40 RSI=rsp+32 RDI=rsp+288')
spans = reads(consumer)
print('168fc40 RSI offset/width', *('%d/%d' % pair for pair in spans))
print('64/64 bytes read once, output byte i from state byte i XOR 7')
bad = bytearray(consumer)
assert bad[0x19d] == 0x26
bad[0x19d] = 0x25
try:
    reads(bad)
except ValueError as exc:
    assert str(exc) == 'input footprint'
    print('reject 168fddd 26->25: duplicate 37 missing 39')
else:
    raise AssertionError('corrupt displacement accepted')

lock = {p['name']: p for p in tomllib.loads((prior/'Cargo.lock').read_text())['package']}
for name, dep in [('ed25519-consensus','sha2'), ('sha2','digest'), ('digest','generic-array'),
                  ('generic-array','version_check'), ('generic-array','typenum')]:
    assert dep in lock[name]['dependencies']
for root in (vc, ga, tn):
    manifest = tomllib.loads((root/'Cargo.toml').read_text())
    name = manifest['package']['name']
    assert manifest['package']['version'] == lock[name]['version']
    if root == ga:
        assert manifest['build-dependencies']['version_check']['version'] == '0.9'
    h = sha256()
    for f in sorted([root/'Cargo.toml', *root.rglob('build.rs'), *(root/'src').rglob('*.rs')]):
        h.update(f.relative_to(root).as_posix().encode()+b'\0'+f.read_bytes()+b'\0')
    print(root.name, 'source set', h.hexdigest())

rust = ['rustc', '+1.95.0']
assert subprocess.check_output(rust+['-V']).startswith(b'rustc 1.95.0 (59807616e ')
with tempfile.TemporaryDirectory(dir='work') as tmp:
    out = Path(tmp)
    common = rust + ['--out-dir', tmp, '-Awarnings']
    subprocess.run(common+['--crate-name','version_check','--crate-type=lib',vc/'src/lib.rs'], check=True)
    subprocess.run(common+['--extern',f'version_check={out}/libversion_check.rlib',
                           '--crate-name','detect',ga/'build.rs'], check=True)
    compiler = subprocess.check_output(['rustup','which','--toolchain','1.95.0','rustc'], text=True).strip()

    def detect(exe):
        return subprocess.check_output([out/'detect'], env=dict(os.environ, RUSTC=exe), text=True).splitlines()

    flags = detect(compiler)
    assert detect(str(out/'absent')) == []
    cfg = [s.split('=',1)[1] for s in flags if s.startswith('cargo:rustc-cfg=')]
    assert cfg == ['relaxed_coherence','ga_is_deprecated']
    print('rustc 1.95.0 cfg', *cfg, 'missing compiler cfg none')
    linux = common + ['--target','x86_64-unknown-linux-gnu','--crate-type=lib','-O','-L',tmp]
    subprocess.run(linux+['--edition=2018','--crate-name','typenum',tn/'src/lib.rs'], check=True)
    codes = []
    for enabled, more in [(True,False),(True,True),(False,True)]:
        options = ['--cfg='+s for s in cfg] if enabled else []
        if more:
            options.append('--cfg=feature="more_lengths"')
        subprocess.run(linux+options+['--crate-name','generic_array','--extern',
                       f'typenum={out}/libtypenum.rlib',ga/'src/lib.rs'], check=True)
        for mode in (['slice','into'] if not more else ['into','from']):
            opts = [] if mode == 'slice' else ['--cfg=owned']
            if mode == 'from':
                opts.append('--cfg=require_from')
            result = subprocess.run(linux+opts+['--emit=obj',packet/'probe.rs'], capture_output=True)
            label = f'cfg={int(enabled)} more_lengths={int(more)} {mode}'
            if (mode == 'into' and not more) or (mode == 'from' and not enabled):
                assert result.returncode and b'GenericArray' in result.stderr and (
                    b'E0277' in result.stderr or b'E0308' in result.stderr)
                print(label, 'rejected by type checker')
                continue
            result.check_returncode()
            with (out/'probe.o').open('rb') as f:
                code = ELFFile(f).get_section_by_name('.text.encode').data()
            ins = decode(code, 0)
            assert ins[-1].mnemonic == 'ret' and lanes(ins[:-1], 'rdi', 0) == mapping
            codes.append(code)
            print(label, len(code), 'bytes, same 64-byte mapping')
    assert len(set(codes)) == 1
    print('probe .text.encode', digest(codes[0]), codes[0].hex())
