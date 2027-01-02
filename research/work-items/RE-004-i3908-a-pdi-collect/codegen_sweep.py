"""Rebuild the same PDI collector under seven library CGU settings; no credit."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import verify as v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--target-dir', type=Path, required=True)
    args = ap.parse_args()
    target_dir = args.target_dir.resolve()
    data = (v.ROOT / 'artifacts/node/115/hl-node').read_bytes()
    v.require(v.digest(data) == v.SHA, 'target digest')
    v.require(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
              == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    baseline = (v.HERE / 'body.bin').read_bytes()
    rows = json.loads((v.HERE / 'codegen-results.json').read_text())['rows']
    with tempfile.TemporaryDirectory(dir=v.ROOT / 'work') as scratch:
        harness = Path(scratch) / 'harness'
        shutil.copytree(v.HERE / 'harness', harness)
        manifest = (harness / 'Cargo.toml').read_text().replace(
            '../../../../src/', str(v.ROOT / 'src') + '/')
        (harness / 'l1/src/lib.rs').write_text('pub mod pdi_collect;\n')
        shutil.copyfile(v.ROOT / 'src/node115-assets/src/pdi_collect.rs',
                        harness / 'l1/src/pdi_collect.rs')
        for row in rows:
            units = row['codegen_units']
            (harness / 'Cargo.toml').write_text(manifest.replace(
                'codegen-units = 256', f'codegen-units = {units}'))
            for stale in sorted((target_dir / 'release/deps').glob('assets_a_pdi_bin-*.o')):
                stale.unlink()
            subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked',
                            '--release', '--manifest-path', str(harness / 'Cargo.toml')],
                           check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target_dir),
                                                RUSTFLAGS='-C save-temps'))
            body, meta = v.extract(target_dir / 'release')
            v.require(body == baseline and v.digest(body) == row['compiled_sha256'],
                      'codegen result drift')
            result = v.inspect(data, body, meta)
            print(units, result['compiled_sha256'], '312 B; 43 residual differences; UNMATCHED', flush=True)

if __name__ == '__main__':
    main()
