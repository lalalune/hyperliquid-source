"""Source layouts of the RE-010 serializer crate: where Token is declared, and through which path it is built."""
import glob
import os
from pathlib import Path
import shutil

CRATE = 'src/node115-alt-trading-action-serialize'
HARNESS = 'research/work-items/RE-010-alt-action-serializers/harness'
ITOA = 'research/work-items/RE-012-node115-tuple-line-writers'
HASH = chr(35)
DECLARATION = HASH + '[derive(Serialize)]\npub struct Token(pub u64);\n'
INDENTED = '\n    ' + HASH + '[derive(Serialize)]\n    pub struct Token(pub u64);\n'
PLACES = {'vote_global': None, 'spot_deploy': 'deploy::spot_deploy', 'hip3_deploy': 'deploy::hip3_deploy',
          'user_outcome': 'user::user_outcome', 'user': 'user', 'outcome': 'outcome', 'types': 'types',
          'validator': 'validator', 'own': 'token', 'heavy': 'token'}


def replace(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError(f'{path}: {text.count(old)} occurrences')
    path.write_text(text.replace(old, new))


def filler(functions, steps):
    lines = ''.join(f'    x = (x ^ {n}) | (x & {n});\n' for n in range(1, steps + 1))
    calls = ''.join(f'    filler::<{n}>();\n' for n in range(functions))
    return ('\n/// Stands for the unrelated code of this module in the target. Only its size matters: it keeps the module\n'
            '/// in a codegen unit of its own.\n' + HASH + '[inline(never)]\nfn filler<const N: u64>() {\n    let mut x = N;\n'
            + lines + '    std::hint::black_box(x);\n}\n\n/// Generic, so that every program that calls it compiles the filler itself.\n'
            'pub fn weight<T>() {\n' + calls + '}\n')


def place_token(tree, place):
    source, module = tree / CRATE / 'src', PLACES[place]
    if module is None:
        return
    replace(source / 'vote_global.rs', DECLARATION, f'pub use crate::{module}::Token;\n')
    if module == 'token':
        replace(source / 'lib.rs', 'pub mod types;', 'pub mod token;\npub mod types;')
        text = '//! Spot token index.\nuse serde::Serialize;\n\n' + DECLARATION
        if place == 'heavy':
            text += filler(150, 250)
            for path in [tree / HARNESS / 'src/main.rs', *sorted((tree / HARNESS / 'src/bin').glob('*.rs'))]:
                replace(path, 'fn main() {', 'fn main() {\n    node115_alt_trading_action_serialize::token::weight::<()>();')
        (source / 'token.rs').write_text(text)
    elif '::' in module:
        file, inner = module.split('::')
        replace(source / f'{file}.rs', f'pub mod {inner} {{\n    use super::*;\n', f'pub mod {inner} {{\n    use super::*;\n' + INDENTED)
    else:
        with open(source / f'{module}.rs', 'a') as out:
            out.write('\n' + DECLARATION.replace('(Serialize)', '(serde::Serialize)'))


def make_tree(root, tree, place):
    """A tree with the crate and harness copied, Token moved, and every other crate linked to the checkout."""
    shutil.rmtree(tree, ignore_errors=True)
    (tree / 'src').mkdir(parents=True)
    (tree / HARNESS).parent.mkdir(parents=True)
    for path in sorted((root / 'src').iterdir()):
        if path.name != Path(CRATE).name:
            (tree / 'src' / path.name).symlink_to(path.resolve())
    shutil.copytree(root / CRATE, tree / CRATE, ignore=shutil.ignore_patterns('target'))
    shutil.copytree(root / HARNESS, tree / HARNESS, ignore=shutil.ignore_patterns('target'))
    (tree / ITOA).symlink_to((root / ITOA).resolve())
    place_token(tree, place)
    return tree
