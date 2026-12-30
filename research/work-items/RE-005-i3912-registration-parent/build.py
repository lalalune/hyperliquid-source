"""Re-use the profile compiler and its locked dependencies in a scratch tree."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

source = Path('research/work-items/RE-005-i3912-registration-profile')
base, dest, mode = sys.argv[1:]
if mode not in ('raw', 'wrapped', 'opaque', 'forced'):
    raise ValueError(mode)


def change(name, before, after):
    path = root/name
    text = path.read_text(encoding="utf-8")
    if text.count(before) != 1:
        raise ValueError(before)
    path.write_text(text.replace(before, after), encoding="utf-8")


with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    for file in ('profile.rs', 'validator.rs', 'ip_model.py', 'build.sh'):
        shutil.copyfile(source/file, root/file)
    if mode != 'forced':
        # Preserve the newtype hint but let rustc decide where to inline bool.
        change('build.sh', r'^    fn serialize_bool(self, v: bool)\|', '')
    if mode != 'opaque':
        change('profile.rs', '    pub struct Unvalidated<T>',
               '    #[serde(transparent)] pub struct Unvalidated<T>')
    if mode != 'wrapped':
        change('validator.rs', 'signer: Option<CSigner>', 'signer: Option<crate::bytes::H160>')
    subprocess.run(['bash', root/'build.sh', base, dest, 'ipv4'], check=True)
