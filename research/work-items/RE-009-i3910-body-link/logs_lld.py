"""Preserve compiler logs, full selected LTO remarks, and the map evidence for each adjudicated call."""
from collections import Counter
from pathlib import Path
import gzip
import re
import sys

from capture_lld import c, require, sha


def save_gzip(file, content):
    file.write_bytes(gzip.compress(content, mtime=0))


def map_excerpt(text, links):
    names = {l['map_member'] for l in links}
    keep = {int(l['start'], 16) for l in links}
    keep.update(int(d['to'], 16) for link in links for d in link['fields'] if 'rejected_code' in d)
    excerpt = []
    for line in text.splitlines(True):
        items = line.split(None, 4)
        if len(items) < 5 or not re.fullmatch('[0-9a-f]+', items[0]):
            continue
        if int(items[0], 16) in keep or (':(.text.' in line and
                Path(items[4].split(':(', 1)[0]).name in names):
            excerpt.append(line)
    return ''.join(excerpt)


def symbols(links):
    grow, = [rel[3] for rel in links[0]['et_rel']['relas'] if rel[0] == 0x3ca]
    return dict(scan=links[0]['et_rel']['names'][0], pair=links[1]['et_rel']['names'][0], grow=grow)


def summary(text, role, links):
    prefix, = [r[3].removeprefix('.text.') for r in links[0]['et_rel']['relas'] if r[0] == 0xaa]
    body, = [r[3].removeprefix('.text.') for r in links[1]['et_rel']['relas'] if r[0] == 0x2b]
    options = {'scan': [(prefix, '5clone17', 'prefix clone')],
               'pair': [(body, 'ptr81drop_in_place', 'optional withdrawals'),
                        (symbols(links)['pair'], '94_$LT$alloc..collections..vec_deque', 'receipt queue')],
               'grow': [(symbols(links)['grow'], '11finish_grow17', 'finish_grow')]}
    decisions = []
    for block in text.split('--- !')[1:]:
        def value(key):
            match = re.search(r'- '+key+r":\s+([^\n]+)", block)
            return match[1].strip("'") if match else None
        cost, limit = value('Cost'), value('Threshold')
        if not cost or not limit:
            continue
        callee, caller = value('Callee'), value('Caller')
        for function, hint, name in options[role]:
            if caller == function and hint in callee:
                decisions.append((name, block.splitlines()[0], int(cost), int(limit)))
    return decisions


def main():
    root = Path(sys.argv[1])
    evidence = root/'evidence'
    folder = evidence/'logs'
    folder.mkdir(exist_ok=True)
    for case, packet in c.read(evidence, 'links').items():
        source = root/case
        links = packet['links']
        for name, digest in packet['logs'].items():
            raw = (source/name).read_bytes()
            require(sha(raw) == digest, 'changed log')
            dest = folder/(case+'.'+name)
            if name == 'link.map':
                excerpt = map_excerpt(raw.decode(), links)
                save_gzip(Path(str(dest)+'.gz'), excerpt.encode())
                print(case, 'map', digest, 'kept', len(excerpt.splitlines()), 'lines')
            elif name == 'compiler.log':
                save_gzip(Path(str(dest)+'.gz'), raw)
            else:
                dest.write_bytes(raw)

        inventory = []
        files = {}
        for file in sorted(source.glob('inline.yaml*')):
            raw = file.read_bytes()
            text = raw.decode()
            inventory.append(f'{sha(raw)}  {file.name}\n')
            for role, sym in symbols(links).items():
                if not re.search(r"^Function:\s+'?"+re.escape(sym)+r"'?\s*$", text, re.M):
                    continue
                require(role not in files, 'non-unique compiler module')
                files[role] = file.name
                save_gzip(folder/(case+'.'+role+'.yaml.gz'), raw)
                decisions = summary(text, role, links)
                require(decisions, 'no inlining decisions')
                print(case, role, file.name, sha(raw))
                for desc, count in Counter(decisions).items():
                    print('  ', desc, 'x', count)
        require(set(files) == set(symbols(links)), 'incomplete inline evidence')
        save_gzip(folder/(case+'.remarks.sha256.gz'), ''.join(inventory).encode())
        (folder/(case+'.roles')).write_text(''.join(f'{k} {v}\n' for k,v in sorted(files.items())))


if __name__ == '__main__':
    main()

