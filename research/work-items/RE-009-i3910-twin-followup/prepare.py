"""Project the existing typed route probe into a fresh compiler directory."""
from pathlib import Path
import shutil
import sys

root, out = map(Path, sys.argv[1:3])
mode = sys.argv[3]
base = root / 'src/node115-base/src'
prior = root / 'research/work-items/RE-009-i3910-twin-reference'
route = (prior / 'route.rs').read_text()
# Keep both measured key widths and the typed drop roots. The insertion
# exercise and the third (72-byte) width are unnecessary here.
start = route.index('    for count in')
end = route.index('    black_box(drop::<Pending')
route = (route[:start] + route[end:]).replace('    exercise::<14>();\n', '')
liner = (base / 'liner.rs').read_text().replace('#[inline]', '#[inline(always)]')
if mode != 'original':
    route = route.replace('    black_box(BufWriter::<File>::flush as *const ());\n', '')
    route = route.replace('Error, Write', 'Error')
    liner = liner.replace('        use std::io::Write;\n', '')
    liner = liner.replace('self.writer().flush()', 'flush_file(self.writer())')
    liner += """
#[inline(never)]
pub fn flush_file(f: &mut BufWriter<File>)->std::io::Result<()> { writer_api::flush(f) }
"""
out.mkdir()
for name in ('cadence', 'daily_liner', 'liner_date', 'record_writer'):
    shutil.copyfile(base / f'{name}.rs', out / f'{name}.rs')
(out / 'route.rs').write_text(route)
(out / 'liner.rs').write_text(liner)
