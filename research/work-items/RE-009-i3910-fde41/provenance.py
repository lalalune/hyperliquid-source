"""Recompute both package metadata arguments from the published #115 Cargo unit rows."""
import json
import sys
from pathlib import Path
from redact import HERE,sha,check

base=Path('research/work-items')
oracle=base/'RE-002-node115-cargo-metadata-oracle'
units=base/'RE-002-i11387-typeid-version-rows'
sys.path.insert(0,str(oracle))
import cargo_metadata


def main():
    source=json.loads((HERE/'shlex.json').read_bytes())
    check(source['features']==['default','std'] and source['package']=='shlex-1.3.0',
          "restore-words target dependency")
    for name,digest in source['source'].items():
        check(digest==sha((Path('src/node115-db/vendor/shlex-1.3.0/src')/name).read_bytes()),
              "registry vs vendor source")
    lines=(oracle/'node-units.tsv').read_text(encoding="utf-8").splitlines()
    quote=cargo_metadata.evaluate([r for r in lines if r.split('\t')[0]=='shlex'])['shlex']
    lines=(units/'units.tsv').read_text(encoding="utf-8").splitlines()
    marked=[r for r in lines if r.split('\t')[1]=='anyhow']
    text=cargo_metadata.evaluate(marked)['anyhow']
    flags=(HERE/'build.sh').read_text(encoding="utf-8")
    for crate,value in (('shlex',quote),('anyhow',text)):
        check(f'--crate-name {crate} -Cmetadata={value}' in flags,"build profile "+crate)
        print(crate,value)
    f=json.loads((HERE/'shared-objects.json').read_bytes())['shell']['type_id']
    t=json.loads((HERE/'profile-objects.json').read_bytes())['shell']['type_id']
    check(f!=t and f in (base/'RE-009-i3910-twin35/objects.json').read_text(encoding="utf-8") and
          t in (oracle/'offline.log').read_text(encoding="utf-8"),"two QuoteError builds")
    print('PASS default,std, same registry and vendored sources, distinct build IDs',f,t)


if __name__=='__main__':
    main()
