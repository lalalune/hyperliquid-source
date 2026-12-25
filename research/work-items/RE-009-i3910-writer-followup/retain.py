"""Add independent serializer and error cleanup roots only to the scratch save driver."""
import hashlib
from pathlib import Path
import sys


def read(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f'unexpected prior input {path.name}')
    return data.decode()


app = Path(sys.argv[1])
driver = app/'db/src/db_home.rs'
manifest = app/'Cargo.toml'
source = read(driver, '617bec54a1e1f2b5ea165dc0dae129e5bddb58ecb26d8d3c506f3f3f7b3a1587')
dependencies = read(manifest, 'bbbbcd40a4bfe9c0a450627d92114e0cb23fd60e1be5c25ed5b33543b3453c70')
read(app/'Cargo.lock', '7a7c80e2f8de08237b6ff20a71abdd401f8f669cf13c823ea74911f3dc7d4fe7')
manifest.write_text(dependencies.replace('rmp = "=0.8.14"', 'rmp = "=0.8.15"'))
old = '    black_box(rmp_serde::to_vec_named::<i64> as fn(&i64)->_);'
new = '''    black_box(rmp_serde::to_vec_named::<serde_json::Value> as fn(&serde_json::Value) -> _);
    black_box(io_cleanup::keep as fn());'''
retain = '''
mod io_cleanup {
    #[inline(never)]
    pub fn keep() {
        std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    }
}
'''
if source.count(old) != 1 or old not in source[source.index('fn main() {'):]:
    raise ValueError('missing serializer root')
if sys.argv[2] == 'negative':
    new, retain = new.splitlines()[0], ''
driver.write_text(source.replace(old, new) + retain)
