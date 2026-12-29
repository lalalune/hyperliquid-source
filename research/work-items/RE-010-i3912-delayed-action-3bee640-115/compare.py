"""Reuse the #115 delayed action probe with a transparent address newtype."""
import json
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORIGINAL = HERE.parent / 'RE-005-node115-delayed-action-rmp-writers'
sys.path.insert(0, str(ORIGINAL))
import verify as writer

writer.HERE = HERE
writer.DOC = json.loads((HERE / 'cases.json').read_text(encoding="utf-8"))


def prepare():
    work = Path(os.environ.get('HLM_TARGET', ROOT/'work/delayed-3bee640')).resolve()
    writer.need((ROOT/'work').resolve() in work.parents, 'use a build directory under work/')
    dest = work/HERE.name/'input'
    source = ORIGINAL/'harness'
    shutil.copytree(source, dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns('target'))
    addr = dest/'src/addr.rs'
    marker = 'pub struct Address(pub H160);'
    text = addr.read_text(encoding="utf-8")
    writer.need(text.count(marker) == 1, 'probe Address declaration')
    addr.write_text(text.replace(marker, '#[serde(transparent)]\n' + marker), encoding="utf-8")
    manifest = dest/'Cargo.toml'
    text = manifest.read_text(encoding="utf-8")
    # Keep the exact dependencies when the probe is staged under work/.
    text = text.replace('"../../../../src/', f'"{ROOT}/src/')
    text = text.replace('"../../RE-008-', f'"{ORIGINAL.parent}/RE-008-')
    manifest.write_text(text, encoding="utf-8")
    writer.DOC['builds']['main']['manifest'] = str(manifest)
    os.environ['HLM_TARGET'] = str(work)


if __name__ == '__main__':
    if '--write' in sys.argv or '--rebuild' in sys.argv:
        prepare()
    writer.main()
