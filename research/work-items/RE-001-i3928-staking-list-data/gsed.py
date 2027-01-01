#!/usr/bin/env python3
"""The few forms of GNU sed that the build scripts of recipes.tsv use, for a host without it: [-i] [-e] SCRIPT... FILE with `[/re/[,$]]` and d, a, i or s."""
from pathlib import Path
import re
import sys


def pattern(text):
    """A basic regular expression as Python writes it."""
    return re.sub(r'\\?[|+?(){}]', lambda m: m[0][1:] if len(m[0]) == 2 else '\\' + m[0], text)


def parse(script):
    at = re.match(r'(?:/((?:[^/\\]|\\.)*)/(,\$)?)?\s*(?:([ai])\\?(.*)|(d)|s(.)(.*))$', script, re.S)
    if not at:
        raise SystemExit('sed form not known: ' + script)
    where = re.compile(pattern(at[1].replace('\\/', '/'))) if at[1] is not None else None
    if at[3]:
        return where, bool(at[2]), at[3], at[4]
    if at[5]:
        return where, bool(at[2]), 'd', None
    fields, field, i = [], '', 0
    while i < len(at[7]):
        c = at[7][i]
        if c == '\\' and i + 1 < len(at[7]):
            field += at[7][i:i + 2]
            i += 2
        elif c == at[6]:
            fields.append(field)
            field = ''
            i += 1
        else:
            field += c
            i += 1
    fields.append(field)
    if len(fields) != 3:
        raise SystemExit('sed form not known: ' + script)
    old, new, flags = fields
    regex = re.compile(pattern(old))
    return where, bool(at[2]), 's', (regex, replacement(new, at[6], regex.groups, script), 'g' in flags)


def replacement(new, delim, groups, script):
    """An s/// replacement as parts: literal text and group numbers (0 for &)."""
    parts, literal, i = [], '', 0
    while i < len(new):
        c = new[i]
        if c == '&':
            parts += [literal, 0]
            literal = ''
        elif c == '\\' and i + 1 < len(new) and new[i + 1] in '&\\' + delim:
            literal += new[i + 1]
            i += 1
        elif c == '\\' and i + 1 < len(new) and new[i + 1].isdigit() and new[i + 1] != '0':
            group = int(new[i + 1])
            if group > groups:
                raise SystemExit('sed form not known: ' + script)
            parts += [literal, group]
            literal = ''
            i += 1
        else:
            literal += c
        i += 1
    return parts + [literal]


def expand(parts, match):
    return ''.join(part if isinstance(part, str) else match[part] or '' for part in parts)


def run(scripts, text):
    out, on = [], set()
    for line in text.splitlines(True):
        before, after, dead = [], [], False
        for k, (where, rest, command, extra) in enumerate(scripts):
            hit = where is None or k in on or where.search(line.rstrip('\n'))
            if not hit or dead:
                continue
            if rest:
                on.add(k)
            if command == 'd':
                dead = True
            elif command == 's':
                line = extra[0].sub(lambda m: expand(extra[1], m), line, count=0 if extra[2] else 1)
            else:
                (before if command == 'i' else after).append(extra + '\n')
        out += before + ([] if dead else [line]) + after
    return ''.join(out)


def main(argv):
    inplace, scripts, files = False, [], []
    while argv:
        a = argv.pop(0)
        if a == '-i':
            inplace = True
        elif a == '-e':
            scripts.append(argv.pop(0))
        elif not scripts:
            scripts.append(a)
        else:
            files.append(a)
    parsed = [parse(s) for s in scripts]
    for f in files:
        text = run(parsed, Path(f).read_text())
        if inplace:
            Path(f).write_text(text)
        else:
            sys.stdout.write(text)


if __name__ == '__main__':
    main(sys.argv[1:])
