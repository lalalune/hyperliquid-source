"""Copy the pinned vendors for the comparison build, changing two inline hints."""
from pathlib import Path
import shutil

for crate, parent, file, line, hint in [
    ('rmp-0.8.14', 'node115-db', 'encode/dec.rs', 'pub fn write_f64<W: RmpWrite>', '#[inline(always)]'),
    ('rmp-serde-1.3.0', 'node-runtime', 'encode.rs',
     '    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>', '    #[inline(never)]'),
]:
    src = Path('src') / parent / 'vendor' / crate
    dst = Path('work/sr8-vendor') / crate
    shutil.copytree(src, dst)
    path = dst / 'src' / file
    code = path.read_text()
    if code.count(line) != 1:
        raise ValueError(path)
    path.write_text(code.replace(line, hint + '\n' + line))
    print(path, hint, line)
