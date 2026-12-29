"""Build drop_in_place::<VoteGlobalAction> from the RE-001-node115-alt-vote-ordering type library and compare it,
arm by arm, with the 0x4df9000 drop glue of node #115. Static only: nothing built or captured is executed.

Usage (repository root):
    python3 research/work-items/RE-012-node115-node-runtime-vote-global-drop-arms/compare.py BUILD_DIR [--system-alloc] [--cg N]
--system-alloc removes the jemalloc global allocator (control). --cg sets CARGO_PROFILE_RELEASE_CODEGEN_UNITS.
"""
import argparse, os, re, shutil, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LIB = ROOT / 'research/work-items/RE-001-node115-alt-vote-ordering'
TARGET = ROOT / 'artifacts/node/115/hl-node'
T_START, T_END = 0x4df9000, 0x4df9352
VARIANTS = 0x6e
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def reader(path):
    f = ELFFile(open(path, 'rb'))
    secs = [(s['sh_addr'], s['sh_size'], s.data()) for s in f.iter_sections()
            if s['sh_type'] == 'SHT_PROGBITS' and s['sh_addr']]
    def rd(a, n):
        for b, z, d in secs:
            if b <= a < b + z:
                return d[a - b:a - b + n]
        raise SystemExit(f'{a:#x} not mapped')
    return rd


def arms(path, start, end):
    rd = reader(path)
    ins = list(MD.disasm(rd(start, end - start), start))
    at = {i.address: k for k, i in enumerate(ins)}
    lea = [i for i in ins[:16] if i.mnemonic == 'lea'][0]
    table = lea.address + lea.size + int(re.search(r'([+-] 0x[0-9a-f]+)', lea.op_str).group(1).replace(' ', ''), 16)
    out = []
    for v in range(VARIANTS):
        k = at[table + struct.unpack('<i', rd(table + 4 * v, 4))[0]]
        seq = []
        while k < len(ins) and len(seq) < 40:
            i = ins[k]
            seq.append(i.mnemonic + ' ' + re.sub(r'0x[0-9a-f]{4,}', 'X', i.op_str))
            if i.mnemonic == 'ret' or (i.mnemonic == 'jmp' and not i.op_str.startswith('0x')):
                break
            if i.mnemonic == 'jmp':
                t = int(i.op_str, 16)
                if t in at and t > i.address:
                    k = at[t]
                    continue
                break
            k += 1
        out.append(seq)
    return out


def build(work, system_alloc, cg):
    src = work / 'src'
    if src.exists():
        shutil.rmtree(src)
    shutil.copytree(LIB / 'base-types', src / 'base-types')
    (src / 'src/bin').mkdir(parents=True)
    for name in ('action.rs', 'l1_map.rs'):
        shutil.copy(LIB / 'src' / name, src / 'src' / name)
    for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'src/lib.rs', 'src/bin/vote_ordering_probe.rs'):
        shutil.copy(HERE / 'model' / name, src / name)
    if system_alloc:
        b = src / 'src/bin/vote_ordering_probe.rs'
        b.write_text('\n'.join(l for l in b.read_text(encoding="utf-8").splitlines() if 'global_allocator' not in l and 'Jemalloc' not in l) + '\n', encoding="utf-8")
    env = {**os.environ, 'CARGO_TARGET_DIR': str(work / 'target'), 'CARGO_INCREMENTAL': '0'}
    if cg:
        env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = str(cg)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--bins'], cwd=src, env=env, check=True)
    exe = work / 'target/release/vote_ordering_probe'
    nm = subprocess.run(['nm', '-S', '--defined-only', str(exe)], capture_output=True, text=True, check=True).stdout
    for line in nm.splitlines():
        if 'drop_in_place' in line and 'drop_in_place$LT$vote_ordering..action..VoteGlobalAction$GT$' in line:
            a, z = line.split()[:2]
            return exe, int(a, 16), int(a, 16) + int(z, 16)
    raise SystemExit('model drop not found')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('work', type=Path)
    ap.add_argument('--system-alloc', action='store_true')
    ap.add_argument('--cg', type=int)
    a = ap.parse_args()
    exe, s, e = build(a.work.resolve(), a.system_alloc, a.cg)
    t, m = arms(TARGET, T_START, T_END), arms(exe, s, e)
    print(f'target {T_START:#x}..{T_END:#x} {T_END - T_START} B; model {s:#x}..{e:#x} {e - s} B')
    diff = [v for v in range(VARIANTS) if t[v] != m[v]]
    print(f'arms equal (normalized instruction walk): {VARIANTS - len(diff)}/{VARIANTS}; differing: {diff}')
    for v in diff:
        print(f'  {v} T: ' + ' ; '.join(t[v][:12]))
        print(f'  {v} M: ' + ' ; '.join(m[v][:12]))


if __name__ == '__main__':
    main()
