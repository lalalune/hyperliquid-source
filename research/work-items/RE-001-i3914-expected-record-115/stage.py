"""RE-001 #3914. Build the existing state probe with the primitive-types chain ID."""
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/'RE-008-alt-state-type-decoders/harness/state'
OTHER = HERE.parent/'RE-001-multisig-vec-bytes-2fb79c0/harness'


def expand(path):
    # Preserve local workspace links while relocating vendor and evidence paths.
    return re.sub(r'path = "((?:\.\./)+(?:src|research)/[^"]*)"',
                  lambda m: f'path = "{(path.parent/m[1]).resolve()}"', path.read_text())


def stage(out):
    shutil.copytree(BASE, out, ignore=shutil.ignore_patterns('target'))
    extra = expand(OTHER/'Cargo.toml')
    deps = extra[extra.index('primitive-types = { path'):extra.index('serde_bytes = { path')]
    (out/'Cargo.toml').write_text(expand(BASE/'Cargo.toml')+'\n'+deps)
    path = out/'l/Cargo.toml'
    dep, = [s for s in extra.splitlines() if s.startswith('primitive-types = { version')]
    path.write_text(path.read_text()+'\n'+dep+'\n')
    path = out/'l/src/fam.rs'
    text = path.read_text()
    pattern = 'pub struct MultiSigVecData {\n    pub signature_chain_id: U256'
    if text.count(pattern) != 1:
        raise ValueError('chain id')
    path.write_text(text.replace(pattern, pattern.replace('U256', 'primitive_types::U256')))
    # A function pointer escaping from visit_map preserves the address-taking
    # std::io::Error drop convention in the decoder's compilation unit.
    path = out/'l/src/lib.rs'
    keep = HERE.parent/'RE-001-i3914-reader-operands-115/keep_io.rs'
    anchor = '    let _ = std::hint::black_box((&mut de).deserialize_seq(de::IgnoredAny));'
    text = path.read_text()
    address = 'pub struct Address(pub H160);'
    if text.count(address) != 1:
        raise ValueError('address type')
    text = text.replace(address, 'pub struct Address(pub primitive_types::H160);')
    if text.count(anchor) != 1:
        raise ValueError('decoder exercise')
    extra = '    let _ = std::hint::black_box((&mut de).deserialize_map(KeepIo));'
    path.write_text(text.replace(anchor, anchor+'\n'+extra) + keep.read_text())
    shutil.copyfile(HERE/'native.lock', out/'Cargo.lock')


if __name__ == '__main__':
    stage(Path(sys.argv[1])/'native')
