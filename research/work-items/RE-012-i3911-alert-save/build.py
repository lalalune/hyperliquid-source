"""Build the writer with serializer, optimization and read-order controls."""
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent/'RE-012-i3911-alert-writer'
BASE = HERE.parent/'RE-012-i3911-a-savep'
sys.path.insert(0, str(BASE))
from rebuild import READER, SRC


def build(work, level, early, late=False):
    out = work / (('late' if late else 'early' if early else 'derive') + str(level))
    out.mkdir()
    reader, source = READER.read_text(encoding="utf-8"), SRC.read_text(encoding="utf-8")
    start = source.rindex('#[inline(never)]', 0, source.index('fn savep<'))
    save = source[start:source.index('#[inline(never)]', start+1)]
    save = save.replace('    stage: impl FnOnce(&[u8], &str) -> Result<()>,\n', '')
    save = save.replace('stage(&bytes, path)', 'transport_savep::stage(&bytes, path)')
    model = reader[:reader.index('/// MultiplierStore')].replace('use boundary::', 'use transport_savep::')
    model += 'use transport_savep::prepare as ensure_dirs;\nuse anyhow::Result;\n' + save
    model += """
#[inline(never)]
#[track_caller]
pub fn store(v: &AlertConfig, path: &str) -> anyhow::Result<()> {
    savep(v, path)
}
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<AlertConfig> {
    read_from_file(path)
}
"""
    model += reader[reader.index('pub mod ext_a'):] + (PRIOR/'roots.rs').read_text(encoding="utf-8")
    if early:
        model = model.replace('Debug, Deserialize, Serialize', 'Debug, Deserialize')
        model += (HERE/'serialize.rs').read_text(encoding="utf-8")
    if late:
        load = '        let threshold = self.bucket_limit_mult_threshold;\n'
        assert model.count(load) == 1 and model.count('        object.serialize_field') == 1
        model = model.replace(load, '').replace('        object.serialize_field',
                                                load+'        object.serialize_field')
    (out/'model.rs').write_text(model, encoding="utf-8")
    (out/'driver.rs').write_text((BASE/'driver.rs').read_text(encoding="utf-8").replace(
        'store as *const (),', 'store as *const (), named as *const (), pretty as *const (),'), encoding="utf-8")
    deps = work/'locked/release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', f'-Copt-level={level}', '-Coverflow-checks=yes',
            '-Ccodegen-units=8', '-L', f'dependency={deps}', '--out-dir', str(out)]
    for name in ('anyhow', 'serde', 'serde_json', 'rmp_serde', 'tikv_jemallocator', 'transport_savep'):
        lib, = deps.glob(f'lib{name}-*.rlib')
        args += ['--extern', f'{name}={lib}']
    subprocess.run(args + ['--crate-type=rlib', '-Clinker-plugin-lto', '-Crelocation-model=pic',
                           out/'model.rs'], check=True)
    subprocess.run(args + ['--extern', f'model={out}/libmodel.rlib', '-Clto=thin', '-Cllvm-args=-threads=4',
                           '-Csave-temps', '-Crelocation-model=pie', out/'driver.rs'], check=True)


if __name__ == '__main__':
    work = Path(sys.argv[1]).resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', '-j4',
                    '--manifest-path', BASE/'Cargo.toml', '--target-dir', work/'locked'],
                   env=dict(os.environ, RUSTFLAGS='-Csave-temps'), check=True)
    for early in (True, False):
        for level in (2, 3):
            build(work, level, early)
    build(work, 2, True, late=True)
