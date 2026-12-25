"""pycall.py FILE FUNC ARGS...: call one function of a packet script. path:X is a Path, no/yes a bool, dir:X a new folder, env: the environment, a number an int, k=v a keyword."""
import importlib.util, sys
from pathlib import Path
f = Path(sys.argv[1]); sys.path.insert(0, str(f.resolve().parent)); sys.argv[0] = str(f)
spec = importlib.util.spec_from_file_location(f.stem, f); m = importlib.util.module_from_spec(spec); sys.modules[f.stem] = m; spec.loader.exec_module(m)
def v(a):
    if a.startswith('dir:'): Path(a[4:]).mkdir(parents=True, exist_ok=True); return Path(a[4:]).resolve()
    if a == 'env:': import os; return dict(os.environ)
    return Path(a[5:]) if a.startswith('path:') else {'no': False, 'yes': True, 'none': None}.get(a, int(a) if a.isdigit() else a)
pos = [v(a) for a in sys.argv[3:] if '=' not in a]; kw = {a.split('=', 1)[0]: v(a.split('=', 1)[1]) for a in sys.argv[3:] if '=' in a}
getattr(m, sys.argv[2])(*pos, **kw)
