"""Compile the two complete peer map probes against the locked allocator."""
from pathlib import Path
import os
import subprocess

HERE = Path(__file__).resolve().parent
WI = Path.cwd() / 'research/work-items'
TREE = WI / 'RE-005-node115-serialization-peer-tree'
HARNESS = WI / 'RE-005-node115-serialization-codec-wave5/harness'


def allocator(out):
    app = WI / 'RE-005-node115-serialization-peer-entry-decode/harness/app'
    subprocess.run(['cargo', '+1.95.0', 'build', '-j', '4', '--offline', '--frozen',
                    '--release', '--manifest-path', app/'Cargo.toml', '--target-dir', out,
                    '-p', 'tikv-jemallocator'], check=True)
    lib, = (out/'release/deps').glob('libtikv_jemallocator-*.rlib')
    return lib


def fork():
    scalar = WI / 'RE-005-node115-bincode-fork-cross-cgu-reloc-placements/harness/z_forks/bincode-fork/src'
    lib = (scalar/'lib.rs').read_text(encoding="utf-8")
    de = (scalar/'de.rs').read_text(encoding="utf-8")
    codec = (HARNESS/'lib_decode.rs').read_text(encoding="utf-8")

    def part(s, a, b):
        return s[s.index(a):s.index(b, s.index(a))]

    constants = part(lib, 'pub const SINGLE_BYTE_MAX', '#[derive(')
    constants += part(lib, '#[derive(Clone, Copy, PartialEq', '#[derive(Clone, Copy)]')
    slow = part(de, '#[cold]', 'pub trait Decode')
    fast = part(de, 'impl Decode for u32', '#[inline(never)]\npub fn decode_u8_array')
    fast = fast.replace('<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>)',
                        '<D: Decoder>(decoder: &mut D)')
    fast = fast.replace('&mut decoder.reader', 'decoder.reader()').replace('decoder.reader.', 'decoder.reader().')
    # Keep the claim/refund implementation and capped vector reader. Exclude
    # the wave5 fixed-width scalar stand-ins and uncapped decode_vec_fn.
    base = codec[:codec.index('impl Decode for u64')]
    base += part(codec, '#[inline]\npub fn decode_slice_len', 'impl<T: Decode> Decode for Vec')
    base += part(codec, 'impl Decode for u8', '#[inline(never)]\npub fn decode_vec_fn')
    return base + constants + slow + fast + (HERE/'roots.rs').read_text(encoding="utf-8")


def compile_probe(out, jem, upper, push=True, hypothesis=False, units=16):
    types = (HARNESS/'types_map.rs').read_text(encoding="utf-8")
    types = types.replace('#[derive', 'pub use ip::NodeIp;\nmod ip { use super::*;\n#[derive')
    types = types.replace('pub struct Peer', '}\npub use rpc::PeerConnectionStatus;\nmod rpc {use super::*;\npub struct Peer')
    types = types.replace('#[inline]', '}\n#[inline]')
    main = (HARNESS/'map_decode.rs').read_text(encoding="utf-8").replace('decode_vec_fn', 'decode_vec_with')
    main = main.replace('jem_shim::JemShim', 'tikv_jemallocator::Jemalloc')
    roots = ['types_crate::tree as *const ()']
    if upper:
        main += (TREE/'split.rs').read_text(encoding="utf-8")
        roots.append('split as *const ()')
    roots.extend(t+'::decode::<DecoderImpl<SliceReader, Configuration>> as *const ()'
                 for t in ('usize', 'u64', 'u32'))
    roots.append('bincode_fork::slow_paths()')
    if push:
        types += """
pub fn push(v: &mut Vec<(NodeIp, PeerConnectionStatus)>, x: (NodeIp, PeerConnectionStatus)) {
    v.push(x)
}
"""
        roots.append('types_crate::push as *const ()')
    main = main.replace('fn main() {', 'fn main() {\n' + ''.join(
        '    std::hint::black_box('+s+');\n' for s in roots))
    (out/'types_map.rs').write_text(types + (TREE/'tree.rs').read_text(encoding="utf-8"), encoding="utf-8")
    (out/'map_decode.rs').write_text(main, encoding="utf-8")
    codec = fork()
    env = os.environ.copy()
    if hypothesis:
        # Code generation experiment only. No general contract for other Reader impls.
        codec = codec.replace('#![forbid(unsafe_code)]', '#![feature(rustc_attrs)] #![forbid(unsafe_code)]')
        codec = codec.replace('#[cold] #[inline(never)]', '#[cold] #[inline(never)] #[rustc_nounwind]')
        env['RUSTC_BOOTSTRAP'] = 'bincode_fork'
    (out/'fork.rs').write_text(codec, encoding="utf-8")
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '--edition=2021', '-Clto=thin']

    def run(*args):
        subprocess.run(flags+list(args), cwd=out, env=env, check=True)

    run('--crate-type=rlib', '--crate-name=bincode_fork', 'fork.rs')
    flags += ['--extern', 'bincode_fork=libbincode_fork.rlib', f'-Ccodegen-units={units}']
    run('--crate-type=rlib', '--crate-name=types_crate', 'types_map.rs')
    flags[-1] = '-Ccodegen-units=16'
    run('--crate-name=l1', '-Csave-temps', '-Ldependency=.', '--extern', 'tikv_jemallocator='+str(jem),
        '-Ldependency='+str(jem.parent), '--extern', 'types_crate=libtypes_crate.rlib', 'map_decode.rs')
