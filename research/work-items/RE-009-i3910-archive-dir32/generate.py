"""Combine the file counter with its existing filtered shell and vendor projections."""
from pathlib import Path
import subprocess
import sys

wi=Path('research/work-items')
prior=wi/'RE-009-i3910-shell-reference'
line=wi/'RE-009-i3910-storage-dec24-file-line-count/harness'
out=Path(sys.argv[1])
profile=sys.argv[2]
subprocess.run([sys.executable,'-B',str(prior/'generate.py'),str(out),profile],check=True)
def unique(src,needle):
    if src.count(needle)!=1:
        raise ValueError('source drift '+needle)
    return src.index(needle)
s=out/'base/shell.rs'
src=s.read_text()
f=(line/'base/shell.rs').read_text()
at=unique(src,'    /// 0x1535fd0')
wrapper=f[unique(f,'    /// 0x1536720'):unique(f,'    /// 0x1535fd0')]
s.write_text(src[:at]+wrapper+src[at:]+'\n'+f[unique(f,'/// Small step'):])
fu=out/'base/fu.rs'
f=(line/'base/fu.rs').read_text()
fu.write_text(fu.read_text()+'\n'+f[unique(f,'/// 0x1500e50'):])
main=out/'main.rs'
src=main.read_text()
at=unique(src,'    base::shell::keep_glue();')
m=(line/'main.rs').read_text()
calls=m[unique(m,'    b(file_n_lines(b'):unique(m,'    b(base::shell::searches')]
main.write_text(src[:at]+calls+src[at:])
