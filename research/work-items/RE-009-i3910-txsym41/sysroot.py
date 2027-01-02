#!/usr/bin/env python3
"""Read unlinked standard library methods from rustc 1.95.0 archives."""
import json
from pathlib import Path
import subprocess

from sweep import digest, u, require


def run(*args):
    return subprocess.check_output(args)


def extract(package, keys):
    libdir = Path(run('rustc','+1.95.0','--print','target-libdir').decode().strip())
    archive, = sorted(libdir.glob('lib'+package+'-*.rlib'))
    member, = [s for s in run('ar','t',archive).decode().splitlines() if s.endswith('cgu.0.rcgu.o')]
    obj = u.Object(run('ar','p',archive,member))
    result = {}
    rows = list(obj.functions())
    for tag, suffix in keys.items():
        (names,sh,start,n), = [r for r in rows if any(s.endswith(suffix) for s in r[0])]
        raw, _ = obj.body(sh,start,n)
        require(start==0 and n==len(obj.section(sh)), 'entire section')
        refs = []
        for k,(kind,s,add) in sorted(obj.relocations(sh).items()):
            require(raw[k:k+4]==bytes(4), 'field bytes')
            refs.append([k,kind,add,obj.symbol(s)])
        f = obj.frame(sh,start)
        unwind = {k:v.hex() if isinstance(v,bytes) else v for k,v in f.items() if k!='start'}
        result[tag] = dict(names=names,raw=raw.hex(),fields=refs,frame=unwind)
        if tag=='once':
            table, = [i for i in obj.rela if obj.section_name(i)==obj.section_name(sh).replace('.text.','.rodata.')]
            require(obj.section(table)==bytes(16),'jump table template')
            rels = [[k,kind,add] for k,(kind,s,add) in sorted(obj.relocations(table).items())
                    if obj.syms[s][2]==sh]
            require(len(rels)==4,'four initializer states')
            result[tag]['switch'] = rels
    return dict(archive=archive.name, archive_sha256=digest(archive.read_bytes()),
                member=member, member_sha256=digest(obj.data), methods=result)


if __name__=='__main__':
    print(json.dumps(dict(std=extract('std',{'once':'5futexNtB5_4Once4call'}),
          core=extract('core',{'unwrap':'6option13unwrap_failed','panic':'9panicking5panic',
                               'panic_fmt':'9panicking9panic_fmt'})),sort_keys=True,indent=1))
