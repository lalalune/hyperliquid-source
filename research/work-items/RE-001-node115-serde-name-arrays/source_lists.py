#!/usr/bin/env python3
"""Compare the target's name lists with the types in src/; writes unmodelled.tsv with --write.

A text-level reading of Rust: fields, variants, rename, rename_all, alias and skip. It does not
expand macros or follow hand-written visitors, so a list can be reported here although some code
handles it. A match means the same names in the same order, not that the type is the target's.
"""
import argparse
import collections
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ATTRIBUTES = r'((?:#\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*)'
TYPE = re.compile(ATTRIBUTES + r'(?:pub(?:\([^)]*\))?\s+)?(struct|enum)\s+(\w+)[^{;(]*\{')
HEADER = 'array\tcount\tfunctions\tnames\tnames_absent_from_src'


def renamed(name, rule, variant):
    parts = name.split('_')
    pascal = name if variant else ''.join(p[:1].upper() + p[1:] for p in parts)
    if rule == 'camelCase':
        return pascal[:1].lower() + pascal[1:]
    if rule == 'PascalCase':
        return pascal
    if rule == 'snake_case' and variant:
        return re.sub(r'(?<!^)([A-Z])', r'_\1', name).lower()
    return name.lower() if rule == 'lowercase' else name


def items(body):
    depth, start = 0, 0
    for i, c in enumerate(body):
        depth += (c in '([{<') - (c in ')]}' or c == '>' and body[i - 1] not in '-=')
        if c == ',' and not depth:
            yield body[start:i]
            start = i + 1
    yield body[start:]


def option(name, text):
    found = re.search(rf'\b{name}\s*=\s*"([^"]+)"', text)
    return found and found[1]


def lists(text):
    """(type name, serialized names in Serde's array order) for each type and string list."""
    text = re.sub(r'/\*.*?\*/', '', re.sub(r'//[^\n]*', '', text), flags=re.S)
    for match in TYPE.finditer(text):
        end, depth = match.end(), 1
        while depth and end < len(text):
            depth += (text[end] == '{') - (text[end] == '}')
            end += 1
        attributes, enum, inner = match[1], match[2] == 'enum', []

        def names(body, rule, variant):
            result = []
            for item in items(body):
                attribute, rest = re.match(r'\s*' + ATTRIBUTES + '(.*)', item, re.S).groups()
                rest = re.sub(r'^pub(\([^)]*\))?\s+', '', rest.strip())
                name = re.match(r'(?:r#)?(\w+)', rest)
                if not name or re.search(r'serde\([^)]*\bskip\b', attribute):
                    continue
                main = option('rename', attribute) or renamed(name[1], rule, variant)
                result += sorted([main, *re.findall(r'\balias\s*=\s*"([^"]+)"', attribute)])
                fields = re.match(r'(?:r#)?\w+\s*\{(.*)\}\s*$', rest, re.S) if variant else None
                if fields:
                    inner.append((fields[1], option('rename_all', attribute) or option('rename_all_fields', attributes)))
            return tuple(result)

        yield names(text[match.end():end - 1], option('rename_all', attributes), enum)
        for body, rule in list(inner):
            yield names(body, rule, False)
    for match in re.finditer(r'\[((?:\s*"\w+"\s*,?)+)\]', text):
        yield tuple(re.findall(r'"(\w+)"', match[1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = collections.defaultdict(list)
    for line in (HERE / 'arrays.tsv').read_text().splitlines()[1:]:
        array, _, functions, names = line.split('\t')
        target[tuple(names.split(','))].append((array, int(functions)))
    source, words = set(), set()
    for path in sorted((ROOT / 'src').rglob('*.rs')):
        if 'vendor' not in path.parts:
            text = path.read_text(errors='replace')
            words.update(re.findall(r'\w+', text))
            if 'tests' not in path.parts:
                source.update(lists(text))
    rows = [HEADER]
    for names in sorted(target.keys() - source, key=lambda n: int(target[n][0][0], 0)):
        absent = [n for n in names if len(n) > 2 and n not in words and n[:1].lower() + n[1:] not in words]
        rows.append('\t'.join([target[names][0][0], str(len(names)), str(sum(u for _, u in target[names])),
                               ','.join(names), ','.join(absent)]))
    print(f'{len(target)} lists: {len(target.keys() & source)} in src, {len(rows) - 1} not, '
          f'{sum(not r.endswith(chr(9)) for r in rows[1:])} with names absent from src')
    if args.write:
        (HERE / 'unmodelled.tsv').write_text('\n'.join(rows) + '\n')


if __name__ == '__main__':
    main()
