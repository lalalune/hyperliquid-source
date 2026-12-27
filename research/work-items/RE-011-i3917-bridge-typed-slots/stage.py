"""Combine the registry and cache, then specialize the action error table for one Rust enum."""
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
sys.path[:0] = [str(ITEMS / 'RE-010-i3912-error-display-match'),
                str(ITEMS / 'RE-005-node115-error-drop-glue')]
import generate
import gen


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f'expected exactly one {old!r}')
    return text.replace(old, new)


def cache(out):
    probe = ITEMS / 'RE-001-i3917-bridge-arbitrum-contract-registry/probe'
    base = ITEMS / 'RE-006-node115-transport-4of4-dec24-build-mode-initializer/harness/base'
    lookup = ITEMS / 'RE-011-node115-agy-bridge-batch1/cache_lookup/src/lib.rs'
    shutil.copytree(probe / 'ext', out / 'ext')
    shutil.copytree(base, out / 'base')
    mode = out / 'base/src/build_mode.rs'
    mode.write_text(replace(mode.read_text(), 'fn argument_summary', 'pub fn argument_summary'))
    s = (probe / 'probe.rs').read_text()
    s = (s[:s.index('pub static TOUCH:')] + 'use parking_lot::Mutex;\n'
         'static ARGUMENTS: LazyLock<String> = LazyLock::new(base::build_mode::argument_summary);\n'
         + s[s.index('#[no_mangle]'):])
    s = replace(s, 'Result<BTreeMap<EvmChain, BTreeMap<Cid, H160>>, u8>',
                'Mutex<BTreeMap<EvmChain, BTreeMap<Cid, H160>>>')
    s = replace(s, 'Ok(res)', 'Mutex::new(res)').replace('&TOUCH', '&ARGUMENTS')
    body = lookup.read_text()
    body = body[body.index('static CACHE:'):body.index('#[cfg(test)]')]
    body = replace(body, 'BTreeMap<Chain, BTreeMap<u128, [u8; 20]>>',
                   'BTreeMap<EvmChain, BTreeMap<Cid, H160>>')
    body = replace(body, 'init_cache', 'contract_addresses')
    body = replace(body, 'key: u128, chain: Chain) -> Option<[u8; 20]>',
                   'key: Cid, chain: EvmChain) -> Option<H160>')
    (out / 'probe.rs').write_text(s + '\n' + body)


def error(out):
    shutil.copy(generate.DISPLAY / 'nested.rs', out)
    (out / 'date-time').symlink_to(ROOT / 'src/node115-date-time-display', target_is_directory=True)
    s = generate.source().split('pub fn fixture(')[0].replace('Failure', 'Error')
    # Order owns the asset string. The nested Ethereum error starts at offset 16.
    # Preserve the prior drop model's nested fields, with explicit 16-byte alignment.
    inner = gen.render().split('\n', 1)[1]
    inner = replace(inner, 'I0([u64; 9])', 'I0([u64; 10])')
    arms = ', '.join('Self::I%d%s => %d' % (i, '(..)' if i in gen.IP else '', i)
                     for i in range(37))
    types = (HERE / 'payloads.rs').read_text()
    types = replace(types, '/* inner */', inner)
    types = replace(types, '/* arms */', arms)
    s = s[:s.index('macro_rules! message')] + types + s[s.index('const LIMIT_'):]
    # These payloads are dropped but are not interpolated in their messages.
    for tag in (126, 137, 189, 192, 193, 194, 265):
        s = replace(s, f'\nE{tag},', f'\nE{tag}({gen.P[tag]}),')
        s = replace(s, f'Self::E{tag}=>', f'Self::E{tag}(..)=>')
    s = replace(s, 'E352(Eth)', 'E352(Inner)')
    s = replace(s, 'E261(String)', 'E261(String,Vec<[u64;2]>)')
    s = replace(s, 'Self::E261(a)=>', 'Self::E261(a,_)=>')
    (out / 'error.rs').write_text(s)


if __name__ == '__main__':
    for name, build in [('cache', cache), ('error', error)]:
        out = Path(sys.argv[1]) / name
        out.mkdir(parents=True)
        shutil.copy(HERE / (name + '.toml'), out / 'Cargo.toml')
        shutil.copy(HERE / (name + '.lock'), out / 'Cargo.lock')
        build(out)
