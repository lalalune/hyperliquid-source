"""RE-009 #3910. Revalidate full compiler captures across support crate paths."""
import argparse
import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PACKET = HERE.parent
sys.path.insert(0, str(PACKET))
from capture import capture, check, one, sha

LANES = ('slot', 'account', 'contract')
DRIVERS = tuple(k + '_extend' for k in LANES)


def suffix(name):
    if re.fullmatch(r'anon\.[0-9a-f]{32}\.\d+', name):
        return ('anon', name.rsplit('.', 1)[1])
    match = re.fullmatch(r'(.+)17h[0-9a-f]{16}E', name)
    check(match is not None, 'unsupported symbol change')
    return ('rust', match[1])


def associations(old, new):
    # Operate on copies, retaining each real compiler artifact unedited.
    before, after = old['functions'], new['functions']
    check(set(old)==set(new) and old['location']==new['location'] and
          set(before)==set(after), 'record shape')
    check(sorted(before[k]['section'] for k in DRIVERS) ==
          sorted(after[k]['section'] for k in DRIVERS), 'driver section positions')
    aliases = {}

    def bind(left, right, movable=False):
        if left != right:
            check(movable and suffix(left)==suffix(right), 'unsupported symbol ' + left)
        check(aliases.setdefault(left, right)==right, 'inconsistent reference')

    for role, a in before.items():
        b = after[role]
        fixed = set(a) - {'symbol','fields'}
        if role in DRIVERS:
            fixed.remove('section')
        check(set(a)==set(b) and all(a[k]==b[k] for k in fixed), 'body or metadata ' + role)
        bind(a['symbol'], b['symbol'], role in DRIVERS)
        for left, right in zip(a['fields'], b['fields'], strict=True):
            check(left[:1]+left[2:]==right[:1]+right[2:], 'operand changed')
            allowed = ((role in DRIVERS and left[0] in (76,98,172,235)) or
                       (role.endswith('_fold') and left[0]==151))
            bind(left[1], right[1], allowed)
    check(len(set(aliases.values()))==len(aliases), 'alias collision')
    for rows in (before, after):
        for lane in LANES:
            fold = rows[lane+'_fold']
            check(one(n for off,n,kind,add in fold['fields'] if off==151) ==
                  rows[lane+'_extend']['symbol'], 'wrong dispatcher')
    return {k:v for k,v in aliases.items() if k!=v}


def controls(original, new):
    passed = []
    for name in ('body', 'dispatcher', 'operand', 'alias', 'CFI', 'section'):
        trial = copy.deepcopy(new)
        rows = trial['functions']
        a, b = rows['slot_extend'], rows['contract_extend']
        if name=='body':
            a['raw'] = bytes([int(a['raw'][:2],16)^1]).hex() + a['raw'][2:]
        elif name=='dispatcher':
            rows['slot_fold']['fields'][0][1] = b['symbol']
        elif name=='operand':
            a['fields'][0][0] += 1
        elif name=='alias':
            a['fields'][2][1] = b['fields'][2][1]
        elif name=='CFI':
            rows['account_fold']['fde'] = rows['account_fold']['fde'][:-2]
        else:
            a['section'] = b['section']
        try:
            associations(original, trial)
        except ValueError:
            passed.append(name)
        else:
            raise AssertionError('undetected ' + name)
    return passed


def relabel(value, aliases):
    if isinstance(value, dict):
        return {aliases.get(k,k):relabel(v,aliases) for k,v in value.items()}
    if isinstance(value, list):
        return [relabel(v,aliases) for v in value]
    return aliases.get(value,value) if isinstance(value,str) else value


def verify(root, out, registry):
    labels = {}
    for key, name in [('joined','object.json'),('direct','control.json')]:
        folder = root / key
        prev = json.loads((PACKET/name).read_text(encoding="utf-8"))
        actual = (folder/'object.json').read_bytes()
        check((json.dumps(capture(folder/'keep'),sort_keys=True,indent=2)+'\n').encode()==actual,
              'capture differs from fresh Rust objects')
        current = json.loads(actual)
        aliases = associations(prev,current)
        print(key,'SHA256',sha(actual),'functions',len(prev['functions']),
              'raw bytes, field positions, types and addends unchanged')
        print(key,'dispatcher sections in slot/account/contract order',
              [prev['functions'][d]['section'] for d in DRIVERS], '->',
              [current['functions'][d]['section'] for d in DRIVERS])
        print(key,'controls rejected', controls(prev, current))
        if key=='joined':
            labels = aliases
            for x,y in sorted(labels.items()):
                print('compiler labels',x,y)
        else:
            check(aliases==labels, 'control uses another symbol map')
        (out/name).write_bytes(actual)
    for name in ('capture.py','compare.py','unwind.py','assignment.py','witnesses.json','unwind.json'):
        shutil.copyfile(PACKET/name, out/name)

    def run(name, *args):
        command = [sys.executable,'-B',out/name,*args]
        if registry:
            command.append('--registry')
        subprocess.run(command,check=True)

    # Run both placements on actual new compiler labels before comparing
    # any reference output. The aliases only compare the two JSON logs.
    sys.stdout.flush()
    run('compare.py','--write',out)
    run('assignment.py','--write')
    run('unwind.py',one((root/'joined/keep').glob('*cgu.02*.o')))
    for name in ('calls.tsv','raw.bin','group.bin','placed.bin','unwind.bin','anchored.bin'):
        got = (out/name).read_bytes()
        check(got==(PACKET/name).read_bytes(),'changed '+name)
        print('byte-identical',name,sha(got))
    for name in ('comparison.json','anchored.json'):
        expected = relabel(json.loads((PACKET/name).read_text(encoding="utf-8")),labels)
        check(expected==json.loads((out/name).read_text(encoding="utf-8")),'changed record '+name)
        print('identical after compiler label substitution',name)
    print('PASS')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('build',type=Path)
    parser.add_argument('--registry',action='store_true')
    args=parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.build, Path(tmp), args.registry)
