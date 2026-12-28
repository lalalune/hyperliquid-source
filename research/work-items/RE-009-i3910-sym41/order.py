"""Generate all four order controls from public Rust symbols, without access to node bytes."""
import subprocess
import sys
from pathlib import Path


def check(ok,msg):
    if not ok:
        raise ValueError(msg)


def symbols(path):
    def lines(*args):
        return subprocess.check_output(['nm','-p','-S','--defined-only',*args,path],text=True).splitlines()
    names={}
    for raw,plain in zip(lines(),lines('-C'),strict=True):
        if '::visit_seq::<' not in plain:
            continue
        x,y=raw.split(maxsplit=3),plain.split(maxsplit=3)
        check(x[:3]==y[:3],'nm order')
        if int(x[1],16)!=116:
            continue
        role='bytes' if '::ByteVisitor<256, 4>' in y[3] else 'hex'
        check(role!='hex' or '::HrVisitor<256, 4>' in y[3],'256-bit visitor')
        kind='array' if '::decode::SeqAccess<' in y[3] else 'copied'
        check(kind!='copied' or '::value::SeqDeserializer<' in y[3],'sequence role')
        names[role+'-'+kind]=x[3]
    return names


def main():
    base=Path(sys.argv[1])
    names={}
    for path in sorted((base/'typed').glob('*.o')):
        names.update(symbols(path))
    check(len(names)==4,'visitor methods')
    for a in (0,1):
        for b in (0,1):
            out=[]
            for role,reverse in [('bytes',a),('hex',b)]:
                pair=[names[role+'-array'],names[role+'-copied']]
                out+=pair[::-1] if reverse else pair
            (base/f'order{a}{b}').write_text('\n'.join(out)+'\n', encoding="utf-8")


if __name__=='__main__':
    main()
