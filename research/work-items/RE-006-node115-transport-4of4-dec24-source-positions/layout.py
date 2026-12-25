"""Give matched functions the source positions of #115.

A panic Location holds file, line and column. The matched sources of this component keep the text of several files of #115
in one file of their own. lay_out() cuts whole items out of such a source, puts them into files with the names of #115 and
moves chosen characters to their line and column with line breaks and spaces. include! keeps the module, so only positions change.
"""
import re


def flat(text):
    """The text on one line, without comment lines."""
    return re.sub(r'\s*\n\s*', ' ', re.sub(r'^\s*//.*$', '', text, flags=re.M))


def place(text, anchors):
    """The text with the character at each anchor on its line and column. An anchor is (words, words before it, line, column)."""
    out, now, at = '', 1, 0
    for words, skip, line, column in anchors:
        if text.count(words + skip, at) != 1:
            raise ValueError(f'{words + skip!r} is not there exactly once')
        here = text.index(words + skip, at) + len(words)
        if line <= now:
            raise ValueError(f'{skip!r}: line {line} is not below line {now}')
        out += flat(text[at:here]) + '\n' * (line - now) + ' ' * (column - 1)
        at, now = here, line
    return out + flat(text[at:]) + '\n'


def item(text, first, before):
    """(start, end) of the text from the words `first` up to the words `before`."""
    if text.count(first) != 1:
        raise ValueError(f'{first!r} is not there exactly once')
    start = text.index(first)
    return start, text.index(before, start) if before else len(text)


def lay_out(text, files):
    """text, {file: [(first, before, prefix, suffix, anchors)]} -> new text, {file: text}. Items keep the order of `files`."""
    cuts, out = [], {}
    for name, parts in files.items():
        body, anchors = '', []
        for first, before, prefix, suffix, wanted in parts:
            start, end = item(text, first, before)
            cuts.append((start, end))
            body += prefix + text[start:end] + suffix + '\n'
            anchors += wanted
        out[name] = place(body, anchors)
    cuts.sort()
    if any(a[1] > b[0] for a, b in zip(cuts, cuts[1:])):
        raise ValueError('two items overlap')
    rest, at = '', 0
    for start, end in cuts:
        rest, at = rest + text[at:start], end
    return rest + text[at:] + ''.join(f'\ninclude!("{name}");' for name in files) + '\n', out
