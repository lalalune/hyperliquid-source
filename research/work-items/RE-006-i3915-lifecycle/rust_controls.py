"""Compile separate, temporary Book mutants and require the direct replay to fail."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
from compare_exchange import HERE, ROOT, SRC, replace_once

CASES = [
    ('owner creation', '                self.note_owner(user);', ''),
    ('removal order', 'statuses.into_iter().chain(cancellations)', 'cancellations.into_iter().chain(statuses)'),
    ('reduce-only rest', '&& self.reduce_only_orders.get(&req.user).is_some_and(|q| q.len() > 1)', '&& false'),
    ('modify side', 'old.side != req.new_side || ', ''),
    ('modify reduce-only', ' || old.reduce_only != req.new_reduce_only', ''),
    ('reservation refusal', '!risk.reserve_resting(&req, remaining)', '!risk.reserve_resting(&req, remaining) && false'),
    ('reservation size', '!risk.reserve_resting(&req, remaining)', '!risk.reserve_resting(&req, req.sz)'),
    ('reservation after fill', '''            if fills.is_empty() {
                return Err(InsertError::RestingLimit);''', '''            if fills.len() <= 1 {
                return Err(InsertError::RestingLimit);'''),
]


def control(out):
    crate = SRC / 'node115-orderbook'
    shutil.copytree(crate / 'src', out / 'src')
    shutil.copy(crate / 'Cargo.lock', out)
    toml = (crate / 'Cargo.toml').read_text().replace('path = "../', f'path = "{SRC}/')
    (out / 'Cargo.toml').write_text(toml)
    (out / 'tests').mkdir()
    test = (crate / 'tests/lifecycle_115.rs').read_text()
    (out / 'tests/lifecycle.rs').write_text(replace_once(
        test, '../../../research/work-items/RE-006-i3915-lifecycle/book.tsv', str(HERE / 'book.tsv')))
    path = out / 'src/matching.rs'
    original = path.read_text()
    env = os.environ.copy()
    # Temporary crate copies share a package identity. Keep their Cargo
    # artifacts private even when the caller exports CARGO_TARGET_DIR.
    env['CARGO_TARGET_DIR'] = str(out / 'target')
    command = ['cargo', 'test', '--offline', '--locked', '--quiet', '--test', 'lifecycle',
               '--', 'book_follows_115_through_replace_match_and_reuse', '--exact']
    for name, a, b in [('unmodified', None, None), *CASES]:
        path.write_text(original if a is None else replace_once(original, a, b))
        proc = subprocess.run(command, cwd=out, capture_output=True, text=True, env=env, check=False)
        if a is None:
            ok = proc.returncode == 0 and 'test result: ok. 1 passed' in proc.stdout
        else:
            ok = (proc.returncode == 101 and 'test result: FAILED. 0 passed; 1 failed' in proc.stdout
                  and ('unexpected risk query' in proc.stdout if name.startswith('modify ')
                       else 'assertion' in proc.stdout and 'failed' in proc.stdout))
        if not ok:
            raise RuntimeError(f'{name}: unexpected result {proc.returncode}\n{proc.stderr}\n{proc.stdout}')
        reason = next((line for line in proc.stdout.splitlines() if 'assertion' in line or 'unexpected risk query' in line), 'OK')
        print('Book', name, 'exit', proc.returncode, reason, flush=True)


if __name__ == '__main__':
    base = ROOT / 'work/lifecycle'
    base.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        control(Path(tmp))
