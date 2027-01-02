"""Build only authored tests using dependencies of the linked decision model."""
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def tests(d):
    path = d/'src/main.rs'
    src = path.read_text()
    test = d/'src/test_epoch.rs'
    test.write_text(src+'\n#[cfg(test)] mod epoch_tests;\n')
    shutil.copyfile(HERE/'epoch_tests.rs', d/'src/epoch_tests.rs')
    deps = d/'target/release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '--test', '-L', 'dependency='+str(deps),
            '--extern', 'base='+str(d/'libbase.rlib')]
    for name in ('anyhow', 'bytes', 'rmp_serde', 'serde_json', 'tikv_jemallocator'):
        lib, = sorted(deps.glob('lib'+name+'-*.rlib'))
        args.extend(['--extern', name+'='+str(lib)])
    exe = d/'epoch_tests'
    subprocess.run([*args, str(test), '-o', str(exe)], check=True)
    out = subprocess.run([str(exe), '--test-threads=1', 'epoch_tests::'], check=True,
                         stdout=subprocess.PIPE, text=True).stdout
    if '3 passed' not in out:
        raise ValueError('missing tests')
    print('\n'.join(line for line in out.splitlines() if line.startswith('test epoch_tests::')))


if __name__ == '__main__':
    tests(Path(sys.argv[1]).resolve())
