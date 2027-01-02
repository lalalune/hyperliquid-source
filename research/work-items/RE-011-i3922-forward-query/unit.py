"""Compile the two pinned public crates together, changing only module paths."""
import hashlib
import os
from pathlib import Path
import tarfile

cache = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry/cache'
pins = {
    'form_urlencoded-1.2.1': 'e13624c2627564efccf4934284bdd98cbaa14e79b0b5a141218e507b3a823456',
    'url-2.5.4': '32f8b686cadd1473f4bd0117a5d28d36b1ade384ea9b5069a1c40aefed7fda60',
}


def source(crate, path):
    archive = next(p for p in sorted(cache.glob('*/' + crate + '.crate'))
                   if hashlib.sha256(p.read_bytes()).hexdigest() == pins[crate])
    with tarfile.open(archive) as tar:
        return tar.extractfile(crate + '/src/' + path).read()


def replace_once(data, before, after):
    if data.count(before) != 1:
        raise ValueError('unexpected source for ' + before.decode())
    return data.replace(before, after)


def assemble():
    src = Path('src')
    entry = (src / 'main.rs').read_bytes()
    entry = replace_once(entry, b'use url::{form_urlencoded, UrlQuery};', b'')
    url = source('url-2.5.4', 'lib.rs')
    url = replace_once(url, b'pub use form_urlencoded;', b'pub mod form_urlencoded;')
    for name in ('host.rs', 'origin.rs', 'parser.rs', 'path_segments.rs', 'quirks.rs', 'slicing.rs'):
        data = source('url-2.5.4', name)
        if name == 'parser.rs':
            data = replace_once(data, b'use form_urlencoded::', b'use crate::form_urlencoded::')
        (src / name).write_bytes(data)
    (src / 'form_urlencoded.rs').write_bytes(source('form_urlencoded-1.2.1', 'lib.rs'))
    (src / 'main.rs').write_bytes(url + b'\n' + entry)


if __name__ == '__main__':
    assemble()
