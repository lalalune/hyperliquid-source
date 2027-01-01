#!/usr/bin/env python3
"""The library code that build.sh compiles into the reader is the published code: all files under src/ of each crate, none added, changed or missing.

CRATES gives the digest of the crate file, as in the lock files of this repository, and the digest of the list "sha256  path" of its src/ files,
taken from that crate file."""
from hashlib import sha256
import os
from pathlib import Path

ROOT = Path(os.environ.get('HL_ROOT', Path(__file__).resolve().parents[3]))
CRATES = {
    'src/node-runtime/vendor/serde-1.0.229': ('4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba', 'd24060bf540031ed6594878582f759d3a46901a1e2a24ed6fa279e61cb12b999'),
    'src/node-runtime/vendor/serde_core-1.0.229': ('67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48', 'acaf18f6120204a6a86f95a7cd0d3d96eb8d3d57d8183c19b32cbcf19ca2b2ac'),
    'src/node-runtime/vendor/serde_derive-1.0.229': ('e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348', '5713f974ac878b73d83a533988acb5e8aec4ec34a683f28d55084a6156cdfe3a'),
    'src/node-runtime/vendor/rmp-serde-1.3.0': ('52e599a477cf9840e92f2cde9a7189e67b42c57532749bf90aea6ec10facd4db', 'f671664ee24b9c921983639bcdd566d5f466fca2054f6b329a193c325ccbafc9'),
    'src/node115-db/vendor/rmp-0.8.14': ('228ed7c16fa39782c3b3468e974aec2795e9089153cd08ee2e9aefb3613334c4', '768cc09d465bdd04b1f6f54000e3bf029f3aedf0a15719ea42776ad1e2cd6e25'),
    'src/node-runtime/vendor/num-traits-0.2.19': ('071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841', '32fff99a12cc6b35449af8d4b13d5f3837bdbb3248794fb59cd61a08d22de004'),
    'src/node-runtime/vendor/byteorder-1.5.0': ('1fd0f2584146f6f2ef48085050886acf353beff7305ebd1ae69500e27c67f64b', 'bcc60b1ef6dba92769ac9b08e244eead883cea9631b4558d11bc14c55d291a45'),
    'src/node115-l1-block-number-precompile/vendor/bytes-1.11.1': ('1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33', '5e97d4cebd840c202e5453594862f639ade7c733d574d37dc1718e59519138ab'),
    'src/node115-base/vendor/chrono-0.4.38': ('a21f936df1771bf62b77f047b726c4625ff2e8aa607c01ec06e5a05bd8463401', '6ef76173b87e32c05e1365f55bdeff10e3925f1764d66bbf3ec96b78a77eb383'),
    'src/node115-db/vendor/const-hex-1.20.0': ('dec64a10a1f3012c9950a1759c99e09444a61087441a9b1ced0039c21365f859', '4bb87702155e2aabf6f1693244a9bb9336b4cab2fa541a0dcb583a59f0801d4c'),
}


def tree(folder):
    files = {p.relative_to(folder).as_posix(): sha256(p.read_bytes()).hexdigest() for p in sorted((folder / 'src').rglob('*')) if p.is_file()}
    return sha256(''.join(f'{d}  {name}\n' for name, d in sorted(files.items())).encode()).hexdigest()


def check():
    for path, (_, want) in CRATES.items():
        if tree(ROOT / path) != want:
            raise ValueError(f'{path} is not the published source')
    print(f'{len(CRATES)} library crates: src/ as published')


if __name__ == '__main__':
    check()
