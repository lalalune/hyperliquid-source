"""Record the actual target dependency without any builder-specific absolute paths."""
from pathlib import Path
import json,hashlib,sys
d=Path(sys.argv[1])/'target/release'
def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()
files=[]
for p in sorted((d/'deps').glob('shlex-*.d')):
    source=Path(p.read_text().splitlines()[0].split()[1])
    if source.parent.parent.name!='shlex-1.3.0':
        continue
    fmt=json.loads((d/'.fingerprint'/p.stem/'lib-shlex.json').read_bytes())
    lib=p.parent/f'lib{p.stem}.rlib'
    files.append(dict(lib=lib.name,lib_sha256=sha(lib),package=source.parent.parent.name,
        source={str(f.name):sha(f) for f in sorted(source.parent.glob('*.rs'))},
        features=json.loads(fmt['features']),profile=fmt['profile'],rustflags=fmt['rustflags']))
if len(files)!=1 or files[0]['features']!=['default','std']:
    raise ValueError('unexpected shlex dependency')
print(json.dumps(files[0],indent=1,sort_keys=True))
