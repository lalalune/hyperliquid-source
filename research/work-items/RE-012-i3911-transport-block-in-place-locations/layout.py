"""Move matched functions, unchanged but for white space and comments, to the lines and columns #115 records.

Items are named by their text, so the anchors survive edits elsewhere in the file. `include!` keeps module and names.
"""
import os
from pathlib import Path
import re


def blank(text):
    """The text with comments as spaces and a mask of the characters inside literals. Length is kept."""
    out, lit, i, n = list(text), [False] * len(text), 0, len(text)
    raw, char = re.compile(r'b?r(#*)"'), re.compile(r"'(\\.[^']*|[^\\'])'")
    while i < n:
        c = text[i]
        if text.startswith('//', i):
            while i < n and text[i] != '\n':
                out[i] = ' '
                i += 1
            continue
        if text.startswith('/*', i):
            # Rust block comments nest.
            depth, j = 1, i + 2
            while depth:
                opened, closed = text.find('/*', j), text.find('*/', j)
                if closed < 0:
                    raise ValueError('unterminated block comment')
                if 0 <= opened < closed:
                    depth, j = depth + 1, opened + 2
                else:
                    depth, j = depth - 1, closed + 2
            out[i:j] = ' ' * (j - i)
            i = j
            continue
        m = raw.match(text, i)
        if m and not (i and (text[i - 1].isalnum() or text[i - 1] == '_')):
            j = text.index('"' + m[1], m.end()) + 1 + len(m[1])
        elif c == '"':
            j = i + 1
            while text[j] != '"':
                j += 2 if text[j] == '\\' else 1
            j += 1
        elif c == "'" and char.match(text, i):
            j = char.match(text, i).end()
        else:
            i += 1
            continue
        lit[i:j] = [True] * (j - i)
        i = j
    return ''.join(out), lit


def once(text, what):
    if text.count(what) != 1:
        raise ValueError(f'{text.count(what)} times: {what!r}')
    return text.index(what)


def item(text, start):
    """End of the item that starts here: its closing brace, or a semicolon before any brace."""
    code, lit = blank(text)
    depth = nest = 0
    for i in range(start, len(code)):
        c = ' ' if lit[i] else code[i]
        nest += (c in '([') - (c in ')]')
        depth += (c == '{') - (c == '}')
        if depth == 0 and nest == 0 and c in '};':
            return i + 1
    raise ValueError('no end of item')


def attributes(text, at):
    """Start of the line above which no attribute or comment of the item stands."""
    at = text.rfind('\n', 0, at) + 1
    while at:
        above = text.rfind('\n', 0, at - 1) + 1
        line = text[above:at].strip()
        if not (line.startswith('//') or line.startswith('#[') and line.endswith(']')):
            if line.endswith(']') or line == ')]':
                raise ValueError(f'an attribute over several lines: {line!r}')
            break
        at = above
    return at


def flat(code):
    """On one line. A literal over several lines is refused."""
    _, lit = blank(code)
    if any(code[i] == '\n' and lit[i] for i in range(len(code))):
        raise ValueError('a literal over several lines')
    return re.sub(r'\s*\n\s*', ' ', code)


def lay_out(source, folder, moves):
    """moves: [(#115 file, header of the enclosing impl or '', item start, {anchor text: (line, column)})].
    '¦' in the anchor text stands before the character that gets the position."""
    text, files = source.read_text(), {}
    for target, header, start, anchors in moves:
        a = once(text, start)
        b = item(text, a)
        a = attributes(text, a)
        body, _ = blank(text[a:b])
        marks = [(once(body, what.replace('¦', '')) + what.index('¦'), place) for what, place in anchors.items()]
        files.setdefault(target, []).append((min(p for _, p in marks), header, body, sorted(marks)))
        text = text[:a] + text[b:]
    lines = []
    for target, items in files.items():
        out, now = '', 1
        for _, header, body, marks in sorted(items, key=lambda x: x[0]):
            out += header + ' { ' if header else ''
            at = 0
            for k, (line, column) in marks:
                if line <= now:
                    raise ValueError(f'{target}:{line} is not below line {now}')
                out += flat(body[at:k]) + '\n' * (line - now) + ' ' * (column - 1)
                at, now = k, line
            out += flat(body[at:]) + (' } ' if header else ' ')
        path = folder / target
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(out + '\n')
        lines.append(f'include!("{path}");\n')
    m = re.search(r'^#\[cfg\(test\)\]\nmod tests', text, re.M)
    k = m.start() if m else len(text)
    source.write_text(text[:k] + '\n' + ''.join(lines) + text[k:])


def tree(ROOT, top, copies, edits=None):
    """A tree like the repository, of links, with real copies of `copies`, and the edits.
    Folders of research/work-items are linked only if they are in `copies` (name the others there with a leading '@')."""
    top = Path(top)
    real = [Path(c) for c in copies if c[0] != '@']
    items = Path('research/work-items')

    def copy(rel):
        (top / rel).mkdir(parents=True, exist_ok=True)
        for entry in os.scandir(ROOT / rel):
            here = rel / entry.name
            if entry.is_dir(follow_symlinks=False) and entry.name not in ('vendor', 'target'):
                copy(here)
            elif entry.is_dir():
                (top / here).symlink_to(ROOT / here)
            else:
                (top / here).write_bytes(Path(entry.path).read_bytes())

    (top / items).mkdir(parents=True)
    (top / 'src').mkdir()
    for entry in os.scandir(ROOT / 'src'):
        if Path('src') / entry.name not in real:
            (top / 'src' / entry.name).symlink_to(ROOT / 'src' / entry.name)
    for rel in real:
        copy(rel)
    for c in copies:
        if c[0] == '@':
            (top / items / c[1:]).symlink_to(ROOT / items / c[1:])
    for name, pairs in (edits or {}).items():
        text = (top / name).read_text()
        for old, new in pairs:
            once(text, old)
            text = text.replace(old, new)
        (top / name).write_text(text)


def move(top, moves):
    """Put the moved items under top/at. Returns the remap flags."""
    flags, seen = [], set()
    for i, (source, group) in enumerate(sorted(moves.items())):
        for target in {t for t, *_ in group}:
            crate = source.rpartition('/src/')[0]
            if (crate, target) in seen:
                raise ValueError(f'{target} twice in {crate}')
            seen.add((crate, target))
        folder = top / 'at' / str(i)
        lay_out(top / source, folder, group)
        flags.append(f'--remap-path-prefix={folder}/=')
    return flags
