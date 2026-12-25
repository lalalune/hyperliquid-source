"""Materialize one independently owned archive, one EVM client and a shared API."""
from pathlib import Path
import sys


def main(src, witness, dst):
    text = src.read_text()
    widget = witness.read_text()
    a = widget.index('pub struct EvmTxLookup {')
    lookup = widget[a:widget.index('}', a)+1]
    head = '#![forbid(unsafe_code)]\n#![allow(dead_code,unused_imports)]\n'
    pre = text[text.index('use db_router'):text.index('#[global_allocator]')]
    router = pre + text[text.index('struct Table'):text.index('type Hash =')]
    router = router.replace('struct Route<', 'pub struct Route<').replace('fn route<', 'pub fn route<')
    router += text[text.index('#[repr(C)]'):text.index('static TXS:')]
    router = router.replace('struct Roots<', 'pub struct Roots<').replace('const fn roots<', 'pub const fn roots<')
    router += '\npub type Hash = [u8; 32];\n'
    at, = [i for i, line in enumerate(router.splitlines()) if 'db: h[' in line]
    assert at <= 50 and router.splitlines()[at].index('[') == 17
    router = '\n'*(50-at) + router
    dst.mkdir(parents=True, exist_ok=True)
    (dst/'db/src').mkdir(parents=True, exist_ok=True)
    (dst/'db/src/db_hub.rs').write_text(router)
    (dst/'db/src/lib.rs').write_text(head+'pub mod db_hub;\n')
    imports = head + pre + '''#[cfg(not(local))]
use db::db_hub::*;
#[cfg(local)]
#[path = "db/src/db_hub.rs"]
mod db_hub;
#[cfg(local)]
use db_hub::*;
'''
    index = text[text.index('type Blocks'):text.index('// Each ordinary')].replace('struct Index', 'pub struct Index')
    block = text[text.index('struct Block {'):text.index('struct Account;')].replace('struct Block', 'pub struct Block')
    rpc = imports + lookup + '\n' + block + index
    rpc += text[text.index('static TXS:'):text.index('static ACCOUNTS:')]
    rpc += text[text.index('static GROUP:'):text.index('const _: ()')]
    rpc = rpc.replace('Place', 'EvmTxLookup').replace('static ', 'pub static ')
    state = imports + text[text.index('struct Account;'):text.index('type Blocks')]
    state = state.replace('struct ', 'pub struct ')
    state += text[text.index('static ACCOUNTS:'):text.index('static GROUP:')].replace('static ', 'pub static ')
    (dst/'archive_index.rs').write_text(rpc)
    (dst/'state_tables.rs').write_text(state)
    roots = text[text.index('fn main() {'):]
    rpc_lines = []
    state_lines = []
    for line in roots.splitlines():
        if 'black_box(&' in line:
            if any('(&'+k+')' in line for k in ('TXS','NUMBERS','BLOCKS','GROUP')):
                rpc_lines.append(line.replace('(&', '(&archive_index::'))
            else:
                state_lines.append(line.replace('(&', '(&state_tables::'))
    for suffix, calls in [('entry', rpc_lines + state_lines), ('reverse', state_lines + rpc_lines)]:
        code = head + pre + text[text.index('#[global_allocator]'):text.index('struct Table')]
        code += 'fn main() {\n'+'\n'.join(calls)+'\n'
        code += '    black_box(drop_in_place::<Writer> as *const ());\n}\n'
        (dst/(suffix+'.rs')).write_text(code)


if __name__ == '__main__':
    main(*(Path(x) for x in sys.argv[1:]))
