"""Write types.tsv: serde wire names of every derived type in the two action-wire crates. See README.md.

A row is kept when the type has at least MIN_NAMES names and MIN_CHARS characters in all, so a short
or generic name list (a, b, c) cannot tie a function to a type. Only action payload types are kept (KIND):
the harness crates also define types the action carries but another module of the node defines (Tif, EthEventKind,
SetBole, order and TWAP state), and those would credit other components' code. A type must also be assigned to
action-wire by the reviewed type table of RE-001 function owners (OWNERS); that drops Hip3SchemaInput,
Hip3SubDeployerActionVariant (dex-registry), RegisterAssetRequest and RegisterAssetRequest2 (assets), and the
types the table does not list, except the 92-tag Action enum itself (ALWAYS), which the table leaves out. Types defined the same way in both crates are listed once.
"""
import csv
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATES = ('src/node115-alt-trading-action-serialize/src', 'src/node115-alt-trading-action-deserialize/src')
MIN_NAMES, MIN_CHARS = 4, 32
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/type-owners.tsv'
ALWAYS = {'Action'}
KIND = re.compile(r'^Action$|(Action\d*|Operation|Variant|Args|Request\d*|Input)$')
ITEM = re.compile(r'((?:\s*#\[[^\]]*\]\s*)*)\s*pub(?:\([a-z]+\))?\s+(enum|struct)\s+(\w+)(?:<[^{(;]*>)?\s*\{')
ATTR = re.compile(r'#\[(serde|derive)\((.*?)\)\]', re.S)


def camel(ident, kind):
    if kind == 'enum':
        return ident[0].lower() + ident[1:]
    head, *rest = ident.split('_')
    return head + ''.join(p[:1].upper() + p[1:] for p in rest)


def body(text, i):
    depth, j = 1, i
    while depth:
        c = text[j]
        depth += c == '{'
        depth -= c == '}'
        j += 1
    return text[i:j - 1]


def members(block, kind, rename_all):
    out, depth, attrs, i = [], 0, '', 0
    for line in block.splitlines():
        s = line.strip()
        if depth == 0 and s.startswith('#['):
            attrs += s
        elif depth == 0 and s and not s.startswith('//'):
            m = re.match(r'(?:pub(?:\([a-z]+\))?\s+)?(r#)?(\w+)', s)
            if m:
                serde = ' '.join(a for k, a in ATTR.findall(attrs) if k == 'serde')
                ren = re.search(r'rename\s*=\s*"([^"]+)"', serde)
                if not re.search(r'\bskip\b|\bflatten\b|\bother\b', serde):
                    name = m.group(2)
                    out.append(ren.group(1) if ren else camel(name, kind) if rename_all else name)
            attrs = ''
        depth += line.count('{') + line.count('(') + line.count('<') - line.count('}') - line.count(')') - line.count('>') + line.count('->')
    return out


def owned():
    with OWNERS.open() as handle:
        return {r['type'] for r in csv.DictReader(handle, delimiter='\t') if r['owner'] == 'component:action-wire'} | ALWAYS


def types():
    keep = owned()
    rows = {}
    for crate in CRATES:
        for path in sorted((ROOT / crate).glob('*.rs')):
            text = path.read_text()
            for m in ITEM.finditer(text):
                attrs, kind, name = m.groups()
                derive = ' '.join(a for k, a in ATTR.findall(attrs) if k == 'derive')
                serde = ' '.join(a for k, a in ATTR.findall(attrs) if k == 'serde')
                if not KIND.search(name) or name not in keep:
                    continue
                if 'Serialize' not in derive and 'Deserialize' not in derive:
                    continue
                if re.search(r'\buntagged\b|\btransparent\b|\binto\b|\bfrom\b', serde):
                    continue
                names = members(body(text, m.end()), kind, 'camelCase' in serde)
                if len(set(names)) < MIN_NAMES or sum(map(len, set(names))) < MIN_CHARS:
                    continue
                key = (name, tuple(names))
                rows.setdefault(key, str(path.relative_to(ROOT)))
    seen = {}
    for (name, names), where in sorted(rows.items(), key=lambda r: r[1]):
        label = name if name not in seen else f'{name}@{Path(where).parent.parent.name}'
        if names in seen.values():
            continue
        seen[label] = names
        yield label, where, names


def main():
    out = list(types())
    with (HERE / 'types.tsv').open('w', newline='') as handle:
        w = csv.writer(handle, delimiter='\t', lineterminator='\n')
        w.writerow(['type', 'definition', 'names', 'fields'])
        for name, where, names in out:
            w.writerow([name, where, ','.join(names), ''])
    print('types', len(out))


if __name__ == '__main__':
    sys.exit(main())
