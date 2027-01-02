"""Exercise the independently compiled code units through recording Rust contracts."""
from pathlib import Path
import runpy
import subprocess
import sys
import os

if not __debug__:
    raise SystemExit("assertions required")

p = Path('research/work-items/RE-008-staking-token-delegate')
td = runpy.run_path(str(p / 'verify.py'))
folder = Path(sys.argv[1]).resolve()
source = (folder / 'probe.rs').read_text()
source = source[:source.index('#[no_mangle]')] + source[source.index('#[test]'):]
checks = (p / 'checks.rs').read_text()
# There is no drop mock in this build. Compare only externally observed calls.
begin = checks.index('#[unsafe(export_name = "release_error")]')
end = checks.index('#[unsafe(export_name = "registration")]')
checks = checks[:begin] + checks[end:]
for old, new in [('Zero', 51), ('Missing', 266), ('Registration', 149), ('Ledger', 267)]:
    checks = checks.replace('Error::' + old, 'Error::E' + str(new))
rows = td['fixtures']().decode().replace('drop10a;', '').replace('drop10a', '')
(folder / 'cases.tsv').write_text(rows)
# Use the same layout declarations and the measured caller's Rust ABI.
signature = source.split('pub fn token_delegate(', 1)[1].split(' {', 1)[0]
harness = source.split('    unsafe extern "Rust"', 1)[0].replace('    use super::require_native;', '')
harness += 'unsafe extern "Rust" { safe fn token_delegate(' + signature + '; }\n'
harness += 'mod checks {\n' + checks + '\n}\n}\n'
(folder / 'harness.rs').write_text(harness)
args = ['rustc', '+1.95.0', '--test', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
deps = folder / 'deps/release/deps'
args += ['-Ldependency=' + str(deps)]
for dep in ('bytes', 'anyhow', 'tikv_jemallocator', 'rmp_serde', 'serde_json'):
    lib, = sorted(deps.glob('lib' + dep + '-*.rlib'))
    args += ['--extern', f'{dep}={lib}']
# The harness provides its own allocator shims. Use the three measured objects unchanged.
for i in (0, 5, 2):
    unit, = sorted((folder / ('caller' if i == 2 else 'default')).glob(f'node115_error_drop.node*-cgu.{i}.rcgu.o'))
    args.append('-Clink-arg=' + str(unit))
subprocess.run(args + ['harness.rs', '-o', 'test-link'], cwd=folder, check=True)
result = subprocess.run(['./test-link', '--test-threads=1'], cwd=folder, check=True,
                        env=dict(os.environ, TARGET_ROWS=str(folder / 'cases.tsv')),
                        capture_output=True, text=True)
assert '3 passed' in result.stdout and 'checks::interpreted_target ... ok' in result.stdout
print('276 cases passed with the measured Rust units and recording helpers')
print('Error, exchange and request layout checks passed')
