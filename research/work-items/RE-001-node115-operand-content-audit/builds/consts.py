"""consts.py PACKET OUT NAME=file...: write string constants of a packet's verify script to files"""
import ast, sys
from pathlib import Path
c = {}
for f in Path(sys.argv[1]).glob('*.py'):
    for n in ast.walk(ast.parse(f.read_text())):
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Constant): c[n.targets[0].id] = n.value.value
for a in sys.argv[3:]:
    k, f = a.split('='); (Path(sys.argv[2]) / f).write_text(c[k])
