#!/usr/bin/env python3
"""Generate the lane's harness programs (lib_<p>/bin_<p>) and workspace members.

Every program is an independent ThinLTO program; see common/types.rs for harness types."""
import os, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))

def nums(a, b):
    return ' '.join(str(i) for i in range(a, b + 1))

FILL_ROOT = '''
include!("../../common/fill.rs");
#[inline(never)]
pub fn vf() {
    vfill!(%s);
}
#[inline(never)]
pub fn rf(x: &[u64]) -> u64 {
    rfill!(x; %s)
}
''' % (nums(1, 120), nums(0, 300))

# name -> (hasher, exerciser, filler, [ (K, V), ... ], comment)
PROGRAMS = {
    # core shape: foldhash keeps IndexMap::insert_full small (inlined into callers) so
    # IndexMapCore::insert_full stays out of line.
    'mix_x': ('F', 'exi', False, [
        ('u64', '[u8; 16]'), ('u64', 'V32n3'), ('u64', 'V32n3r'), ('u64', 'V32q2'), ('u64', 'V32e'),
        ('FB<16>', 'u64'), ('u64', 'W<7>'), ('FB<20>', 'V64b'), ('FB<20>', 'W<4>'),
        ('u64', 'VZ<6>'), ('FB<20>', 'VN<23>'), ('FB<20>', 'VT<27>'), ('FB<20>', 'W<3>'),
        ('FB<20>', 'VS<7>'), ('FB<20>', 'VO<7>'), ('FB<20>', 'VO<12>'), ('FB<20>', 'VS<12>'),
        ('FB<20>', 'VS<13>'), ('FB<20>', 'VO<13>'),
        ('FS<16>', 'u64'), ('FB<20>', '[u32; 8]'), ('FB<20>', 'VTB<26>'),
        ('FB<20>', 'VV<7>'), ('FB<20>', 'VOV<7>'), ('FB<20>', 'VV<12>'), ('FB<20>', 'VOV<12>'),
        ('FB<20>', 'VV<13>'), ('FB<20>', 'VOV<13>'), ('FB<20>', 'Vec<String>'),
        ('FB<20>', 'VD<7>'), ('FB<20>', 'VOD<7>'), ('FB<20>', 'VD<12>'), ('FB<20>', 'VOD<12>'),
        ('FB<20>', 'VD<13>'), ('FB<20>', 'VOD<13>'), ('FB<20>', 'Vec<BD>'), ('FB<20>', 'VTD<25>'),
    ], 'foldhash maps, core shape'),
    # core shape, all operations and re-ordering.
    'mix_w': ('F', 'exs', False, [
        ('FS<16>', 'u64'), ('FB<16>', 'u64'),
        ('FB<20>', 'W<4>'), ('FB<20>', 'W<3>'), ('FB<20>', '[u8; 20]'), ('FB<20>', 'Vec<String>'),
    ], 'foldhash maps, all operations and one re-ordering'),
    'mix_s': ('F', 'exs1', False, [
        ('FB<20>', '[u32; 8]'), ('FB<20>', 'W<4>'), ('FB<20>', '[u8; 20]'),
    ], 'foldhash maps, inserts and one re-ordering'),
    'mix_u': ('F', 'exe', False, [
        ('FB<20>', 'W<4>'), ('FB<20>', 'W<3>'), ('FB<20>', 'V64b'), ('FB<20>', 'VOD<7>'), ('FB<20>', 'VTD<25>'),
    ], 'foldhash maps, inserts and default-filling entry'),
    'mix_t': ('F', 'exf', False, [
        ('FB<20>', 'W<4>'), ('FB<20>', 'VN<23>'), ('FB<20>', 'VOD<7>'),
    ], 'foldhash maps, inserts and value-filling entry'),
    'mix_v': ('F', 'exc', False, [
        ('FB<20>', 'W<4>'), ('FB<20>', 'VOD<7>'), ('FB<20>', 'VN<23>'), ('FB<20>', '[u8; 20]'),
        ('FB<20>', 'u64'), ('FB<20>', 'W<3>'), ('FB<20>', 'VOV<7>'), ('u64', 'VZ<6>'),
        ('u64', 'W<4>'), ('u64', '[u8; 32]'),
    ], 'foldhash maps, core-level operations'),
    # several FB<20>-keyed maps with all operations: hash shared by several callers.
    'mix_h': ('R', 'exg', True, [
        ('FB<20>', 'W<3>'), ('FB<20>', 'V64b'),
    ], 'RandomState, FB<20> keys, insert and lookup'),
    'mix_l': ('R', 'exh', True, [('FB<20>', 'W<4>')], 'RandomState, insert, lookup and entry'),
    'mix_m': ('R', 'exh', True, [('FB<20>', 'VN<23>')], 'RandomState, insert, lookup and entry'),
    'mix_o': ('R', 'exj', True, [('FB<20>', 'W<4>')], 'RandomState, insert, lookup, entry'),
    'mix_p': ('R', 'exj', True, [('FB<20>', 'VN<23>')], 'RandomState, insert, lookup, entry'),
    'mix_q': ('R', 'exj', True, [('FB<20>', 'VOV<7>')], 'RandomState, insert, lookup, entry'),
    'mix_r': ('R', 'exj', True, [('FB<20>', 'Vec<String>')], 'RandomState, insert, lookup, entry'),
    'mix_f': ('R', 'exj', True, [('FB<20>', 'VT<27>')], 'RandomState, insert, lookup, entry'),
    'mix': ('R', 'exit', True, [
        ('u64', 'u64'), ('u64', 'f64'), ('FB<20>', '()'), ('u64', 'V32n3'),
    ], 'RandomState, inline SipHash'),
    'mix_y': ('R', 'exit', True, [
        ('FB<20>', 'u64'), ('u64', 'V32q2'), ('u64', 'VZ<6>'), ('FB<16>', 'u64'),
    ], 'RandomState, inline SipHash'),
    'mix_z': ('R', 'exit', True, [
        ('FB<20>', '[u8; 20]'), ('u64', 'VS<15>'), ('u64', 'VS<19>'),
    ], 'RandomState, inline SipHash'),
    'mix_a': ('R', 'exit', True, [
        ('FB<20>', '[u32; 8]'), ('u64', 'VV<7>'), ('u64', 'VOV<7>'), ('u64', 'VV<10>'), ('u64', 'VOV<10>'),
    ], 'RandomState, inline SipHash'),
    'mix_b': ('R', 'exit', True, [('FB<20>', 'Vec<String>'), ('u64', 'VV<15>'), ('u64', 'VV<19>'), ('u64', 'VOV<15>')], 'RandomState, inline SipHash'),
    'mix_c': ('R', 'exit', True, [('FB<20>', 'VD<1>'), ('u64', 'VD<7>'), ('u64', 'VOD<7>')], 'RandomState, inline SipHash'),
    'mix_d': ('R', 'exit', True, [('FB<20>', 'VD<7>'), ('u64', 'VD<10>'), ('u64', 'VOD<10>')], 'RandomState, inline SipHash'),
    'mix_e': ('R', 'exit', True, [('FB<20>', 'VS<1>')], 'RandomState, inline SipHash'),
    'mix_k': ('R', 'exit', True, [('FS<16>', 'u64'), ('u64', 'VOV<19>')], 'RandomState, inline SipHash'),
}

HASHERS = {'R': 'std::collections::hash_map::RandomState', 'F': 'foldhash::fast::RandomState'}

def lib_src(name, hasher, exer, filler, types, comment):
    s = '#![forbid(unsafe_code)]\n#![allow(dead_code)]\n'
    s += f'// Program "{name}": {comment}.\n'
    s += 'include!("../../common/types.rs");\n'
    s += f'use {HASHERS[hasher]} as S;\n'
    if filler:
        s += FILL_ROOT
    s += '\npub fn run_all(x: &[u8]) -> usize {\n    let n = x.len() as u64;\n'
    for k, v in types:
        s += f'    {exer}::<{k}, {v}, S>(n);\n'
    if filler:
        s += '    vf();\n    core::hint::black_box(rf(&[n, n + 1]));\n'
    s += '    0\n}\n'
    return s

def main():
    for d in sorted(os.listdir(HERE)):
        if (d.startswith('lib_mix') or d.startswith('bin_mix')) and d.split('_', 1)[1] not in PROGRAMS:
            shutil.rmtree(os.path.join(HERE, d))
    members = []
    for name, (h, ex, fill, types, comment) in PROGRAMS.items():
        lib, bin_ = f'lib_{name}', f'bin_{name}'
        os.makedirs(f'{HERE}/{lib}/src', exist_ok=True)
        os.makedirs(f'{HERE}/{bin_}/src', exist_ok=True)
        open(f'{HERE}/{lib}/Cargo.toml', 'w').write(f'''[package]
name = "hl_w21_ihb_lib_{name}"
version = "0.0.0"
edition = "2021"

[dependencies]
indexmap = {{ version = "=2.7.1", features = ["serde"] }}
hashbrown = "=0.15.2"
foldhash = "=0.1.5"
serde = {{ version = "=1.0.229", features = ["derive"] }}
serde_json = "=1.0.154"
''')
        open(f'{HERE}/{bin_}/Cargo.toml', 'w').write(f'''[package]
name = "hl_w21_ihb_bin_{name}"
version = "0.0.0"
edition = "2021"

[dependencies]
hl_w21_ihb_lib_{name} = {{ path = "../{lib}" }}
tikv-jemallocator = "=0.6.0"
''')
        open(f'{HERE}/{bin_}/src/main.rs', 'w').write(f'''#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() {{
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {{ return; }}
    hl_w21_ihb_lib_{name}::run_all(args[1].as_bytes());
}}
''')
        new = lib_src(name, h, ex, fill, types, comment)
        p = f'{HERE}/{lib}/src/lib.rs'
        if not os.path.exists(p) or open(p).read() != new:
            open(p, 'w').write(new)
        members += [lib, bin_]
    ws = '[workspace]\nmembers = [' + ', '.join(f'"{m}"' for m in members) + ''']
resolver = "2"

[profile.release]
opt-level = 3
overflow-checks = true
lto = "thin"
'''
    open(f'{HERE}/Cargo.toml', 'w').write(ws)

if __name__ == '__main__':
    main()
