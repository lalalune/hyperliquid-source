"""Negative control: build the harness at other codegen-unit counts and print the size of the instance.

usage: sweep.py UNITS...   (offline cargo builds into a temporary directory; nothing is executed)"""
import os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
NEEDLE = ('17TransactionSigned', 'U8Deserializer')  # v0 names carry the generic arguments


def sizes(units):
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0', CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q', '--target', 'x86_64-unknown-linux-gnu'],
                       cwd=HERE / 'harness', env=env, check=True, capture_output=True)
        out = []
        for o in sorted((Path(tmp) / 'x86_64-unknown-linux-gnu/release/deps').glob('evm_transaction_signed_u8*.rcgu.o')):
            for line in subprocess.run(['nm', '-S', '--defined-only', str(o)], capture_output=True, text=True).stdout.splitlines():
                f = line.split()
                if len(f) == 4 and all(n in f[3] for n in NEEDLE):
                    out.append(int(f[1], 16))
        return sorted(out)


for u in sys.argv[1:]:
    print('codegen-units=%s: TransactionSigned::deserialize over U8Deserializer: %s bytes' % (u, sizes(int(u)) or 'none'))
