"""RE-009 #3923. Check both reserve and EMA paths, including all 67 RELA fields."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Load a private instance of the state-map comparator with this packet's roles.
base = HERE.parent / 'RE-009-node115-abci-high-state-maps/verify.py'
spec = importlib.util.spec_from_file_location('state_maps', base)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
require, sha = q.require, q.sha
TRIPLE, TARGET, SHA, Image = q.TRIPLE, q.TARGET, q.SHA, q.Image

ROWS, RESERVE, BUFFERED, EMA, EMA_BUF = 0x4daa150, 0x58de5a0, 0x58de950, 0x4d76e60, 0x4d769a0
TYPES = {ROWS: 'Accumulators', RESERVE: 'Reserve', BUFFERED: 'Reserve',
         EMA: 'Average', EMA_BUF: 'Average'}
q.SIZES = dict(zip(TYPES, [233, 457, 877, 558, 1215], strict=True))
UINT = ('write_uint', 0x57d00b0)
BUF_UINT = ('write_uint', 0x57cfd20)
BUF_STR = ('write_str', 0x57cf5d0)
F64 = ('write_f64', 0x4e380c0)
GROW = ('do_reserve_and_handle', 0x5963a10)
TIME = (b'last_sample_time', 0x451250)
COUNT = (b'n_samples', 0x916b13)
KEY = (b'ema', 0x937fd1)
q.SITES = {
    ROWS: [('collect_seq', 0x52ca490)],
    RESERVE: [q.HEADER, q.ARRAY, (b'spot', 0x45a090), q.STRING, UINT,
              (b'order_ntl', 0x937fc2), q.STRING, UINT, (b'max_px', 0x937fcb),
              q.STRING, F64, KEY, q.STRING, ('reserve_maps..Average', EMA)],
    BUFFERED: [BUF_UINT, BUF_UINT, KEY, BUF_STR, ('reserve_maps..Average', EMA_BUF)] + [GROW]*9,
    EMA: [q.HEADER, q.ARRAY, (b'num', 0x916afd), q.STRING, F64,
          (b'denom', 0x916b00), q.STRING, F64, (b'decay_duration', 0x916b05),
          q.STRING, F64, TIME, q.STRING, ('collect_str', 0x5307510),
          ('serialize_none', 0x52f0080), COUNT, q.STRING, UINT],
    EMA_BUF: [TIME, BUF_STR, ('collect_str', 0x5307170), ('serialize_none', 0x52f0170),
              COUNT, BUF_STR, BUF_UINT] + [GROW]*13,
}


def caller(node):
    for parent, site in [(0x5480950, 0x5481328), (0x5481900, 0x54822d8)]:
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == '0x5676f80'
                    for i in node.instructions(parent)), 'Exchange caller')
    writer = node.instructions(0x5676f80)
    ref, = [i for i in writer if i.mnemonic == 'lea' and 'rip' in i.op_str]
    key = b'reserve_accumulators'
    require(node.read('.rodata', ref.address+ref.size+ref.disp, len(key)) == key
            and node.calls(0x5676f80) == [q.STRING[1]], 'reserve field')
    require(any(i.mnemonic == 'jmp' and i.address == 0x5676fbc and i.op_str == hex(ROWS)
                for i in writer), 'wrong tail destination')


def check_chain(build, node, rows):
    caller(node)
    targets = {}
    for a, row in rows.items():
        for r in row['relocations']:
            t = r['target_destination']
            pair = (r['compiled_destination'], t)
            require(targets.setdefault(t, pair) == pair, 'inconsistent specialization')
    for a in [EMA, EMA_BUF]:
        require(targets[a][0] == rows[a]['compiled_va'], 'wrong nested EMA writer')
    for idx, image in enumerate((build, node)):
        def addr(site):
            return targets[site[1]][idx]

        for role, tags in [(q.HEADER, {0x80, 0xdf}), (q.ARRAY, {0x90, 0xdd}),
                           (UINT, {0xcc, 0xcf}), (BUF_UINT, {0xcc, 0xcf}),
                           (q.STRING, {0xa0, 0xd9, 0xdb}), (BUF_STR, {0xa0, 0xd9, 0xdb}),
                           (F64, {0xcb})]:
            require(tags <= q.constants(image, addr(role)), 'marker mismatch')
        grow, = image.calls(addr(GROW))
        if idx:
            require(grow == 0x5963650, 'native buffer growth')
        else:
            build.named(grow, 'finish_grow')
        require(image.calls(addr(F64)) == [grow, grow, addr(GROW), addr(GROW)]
                and any(i.mnemonic == 'bswap' for i in image.instructions(addr(F64))), 'f64 endian')
        for collect, none, string, size in [(0x5307510, 0x52f0080, q.STRING, 232),
                                             (0x5307170, 0x52f0170, BUF_STR, 98)]:
            timestamp, nil = targets[collect][idx], targets[none][idx]
            require(image.sizes[timestamp] == 337 and image.calls(timestamp)[0] == addr(string),
                    'timestamp string path')
            require(image.sizes[nil] == size and 0xc0 in q.constants(image, nil), 'nil marker')

    seq = targets[0x52ca490][0]
    pair, = {v for v in build.calls(seq) if v in build.funcs and
             rows[RESERVE]['compiled_va'] in build.calls(v)}
    require(build.calls(seq).count(pair) == 2 and 0x92 in q.constants(build, pair),
            'compiled pair dispatch')
    require(build.calls(pair) == [targets[t][0] for t in (0x57ceba0, UINT[1])]
            + [rows[RESERVE]['compiled_va'], targets[BUF_UINT[1]][0],
               rows[BUFFERED]['compiled_va'], targets[GROW[1]][0]], 'compiled pair writers')
    require(node.calls(0x52ca490)[:11] == [
        0x57ceba0, 0x51362c0, 0x531f560, 0x57ceba0, UINT[1], RESERVE,
        0x5324f50, 0x53206b0, 0x57cee80, BUF_UINT[1], BUFFERED], 'native pair writers')
    require(0x92 in q.constants(node, 0x52ca490) and
            node.calls(0x531f560) == [0x57ceba0, UINT[1], UINT[1]] and
            node.calls(0x53206b0) == [0x57cee80, BUF_UINT[1], BUF_UINT[1]], 'native key')
    return pair


def measure(elf, node):
    build = Image(elf)
    blob = bytearray()
    rows = {}
    for a, ty in TYPES.items():
        va, = [v for v, s in build.funcs.items() if 'reserve_maps..'+ty in s.name
               and s['st_size'] == q.SIZES[a]]
        row, code = q.identify(build, node, a, va, len(blob))
        rows[a] = row
        blob.extend(code)
        print(f"{a:#x} compiled {va:#x}, {len(code)} B, "
              f"{row['raw_equal_bytes']} raw equal, {row['non_relocation_bytes']} unmasked equal")
        for r in row['relocations']:
            print(f"  +{r['offset']:#x} type {r['type']} {r['role']} "
                  f"{r['compiled_destination']:#x} -> {r['target_destination']:#x}")
    pair = check_chain(build, node, rows)
    return dict(packet=HERE.name, target_sha256=SHA, records=list(rows.values()),
                compiled_pair=pair, pair_calls=build.calls(pair), bodies_sha256=sha(blob)), bytes(blob)
def rebuild(tmp):
    env = dict(os.environ, CARGO_HOME=str(tmp / 'home'), CARGO_TARGET_DIR=str(tmp / 'target'),
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=f'--remap-path-prefix={ROOT}=/repo')
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--target',
           TRIPLE, '--', '-C', 'link-arg=-Wl,--emit-relocs']
    print(' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env, cwd=HERE / 'probe')
    return (tmp / 'target' / TRIPLE / 'release/reserve_maps').read_bytes()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'wrong rustc')
    node = Image(TARGET.read_bytes(), True)
    print(HERE.name, SHA, version)
    (ROOT / 'work').mkdir(exist_ok=True)
    print("CARGO_HOME and CARGO_TARGET_DIR fresh per build, --remap-path-prefix=<root>=/repo")
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as folder:
            elf = rebuild(Path(folder))
        print(f'build {i+1} ELF SHA-256 {sha(elf)}')
        result = measure(elf, node)
        if i == 0:
            baseline = result
            elf_sha = sha(elf)
        else:
            require(sha(elf) == elf_sha, 'linked ELF drift')
            require(result == baseline, 'two-build mismatch')
    records, blob = result
    q.controls(records["records"], blob, node)
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(records, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, f'{name} drift')
        print(name, sha(data))


if __name__ == '__main__':
    main()
