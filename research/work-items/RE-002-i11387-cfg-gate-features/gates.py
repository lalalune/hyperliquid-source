#!/usr/bin/env python3
"""cfg gates of a Rust crate's source tree. MIT, offline.

gates(root) walks the module tree from the library root and returns, per file, a function (line, column) -> list of cfg
expressions that must all hold for a token at that place to be compiled. Only attributes with an extent that can be read
off the token stream are used: `#[cfg(..)]` on an item, field, arm, statement or block, `#![cfg(..)]` for the rest of the
enclosing block or file, `mod x;` for the file it names, and macros of the crate whose body puts one cfg in front of
their input. An extent that is cut short only loses evidence.
"""
import re

TOKEN = re.compile(r'''(?P<skip>\s+|//[^\n]*)|(?P<block>/\*)|(?P<raw>[bc]?r(?P<h>\#*)")|(?P<str>[bc]?"(?:[^"\\]|\\.)*")
|(?P<chr>b?'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[^}]*\}|.))')|(?P<life>'[A-Za-z_]\w*)|(?P<num>\d[\w]*(?:\.\d[\w]*)?)
|(?P<id>(?:r\#)?[A-Za-z_]\w*)|(?P<p>=>|::|->|.)''', re.X | re.S)
OPEN, CLOSE = {'(': ')', '[': ']', '{': '}'}, {')', ']', '}'}
ITEMS = {'pub', 'fn', 'impl', 'mod', 'struct', 'enum', 'trait', 'unsafe', 'extern', 'const', 'static', 'use', 'type', 'let',
         'macro_rules', 'async', 'union', 'default'}


def lex(text):
    """[(token, line, column, kind, extra)]: the 1-based column in characters, and what it grows by if a tab is 4 wide.

    Locations of #115 in files with tabs use both ways of counting."""
    out, i, line, start = [], 0, 1, 0
    while i < len(text):
        m = TOKEN.match(text, i)
        kind, end = m.lastgroup, m.end()
        if kind == 'h':
            kind = 'raw'
        if m['block']:
            depth, end = 1, i + 2
            while depth and end < len(text):
                n = re.compile(r'/\*|\*/').search(text, end)
                if not n:
                    end = len(text)
                    break
                depth += 1 if n[0] == '/*' else -1
                end = n.end()
        elif m['raw']:
            end = text.index('"' + m['h'], end) + 1 + len(m['h'])
            kind = 'str'
        s = text[i:end]
        if kind not in ('skip', 'block'):
            out.append((s, line, i - start + 1, kind, 3 * text.count('\t', start, i)))
        n = s.count('\n')
        if n:
            line += n
            start = i + s.rindex('\n') + 1
        i = end
    return out


def match(tok, i):
    """Index of the bracket that closes tok[i]."""
    depth = 0
    for j in range(i, len(tok)):
        if tok[j][3] == 'p':
            depth += (tok[j][0] in OPEN) - (tok[j][0] in CLOSE)
            if not depth:
                return j
    return len(tok) - 1


def extent(tok, i):
    """Last token of the thing that starts at i (after its attributes)."""
    while i < len(tok) and tok[i][0] == '#' and tok[i + 1][0] == '[':
        i = match(tok, i + 1) + 1
    if i >= len(tok):
        return len(tok) - 1
    first, depth, j = tok[i][0], 0, i
    item, to_semi = first in ITEMS, False
    for k in range(i, min(i + 4, len(tok))):
        if tok[k][0] in ('let', 'use', 'type', 'static') or tok[k][0] == 'const' and tok[k + 1][0] not in ('fn', 'unsafe', 'extern', 'async', '{'):
            to_semi = True
        if tok[k][0] not in ITEMS and tok[k][0] not in ('(', 'crate', ')'):
            break
    while j < len(tok):
        t, kind = tok[j][0], tok[j][3]
        if kind == 'p':
            if t in OPEN:
                depth += 1
            elif t in CLOSE:
                depth -= 1
                if depth < 0:
                    return j - 1
                if t == '}' and not depth and not to_semi:
                    return j
            elif not depth and (t == ';' or t == ',' and not item):
                return j
        j += 1
    return len(tok) - 1


def parse_cfg(tok):
    """Nested tuples from the tokens inside cfg( ... )."""
    def term(i):
        name = tok[i][0]
        if i + 1 < len(tok) and tok[i + 1][0] == '(':
            i, args = i + 2, []
            while tok[i][0] != ')':
                v, i = term(i)
                args.append(v)
                if tok[i][0] == ',':
                    i += 1
            return (name, *args), i + 1
        if i + 1 < len(tok) and tok[i + 1][0] == '=':
            return ('=', name, tok[i + 2][0].strip('"')), i + 3
        return ('=', name, None), i + 1
    return term(0)[0]


def spans(tok, macros):
    """[(first token, last token, cfg)] and [(name, path, cfg list, token index)] of the `mod x;` declarations."""
    out, mods, depth, stack = [], [], 0, []
    for i, (t, _, _, kind, _) in enumerate(tok):
        if kind == 'p' and t in OPEN:
            stack.append(i)
        elif kind == 'p' and t in CLOSE and stack:
            stack.pop()
        if t == '#' and kind == 'p' and i + 3 < len(tok):
            inner = tok[i + 1][0] == '!'
            b = i + 1 + inner
            if tok[b][0] == '[' and tok[b + 1][0] == 'cfg' and tok[b + 2][0] == '(':
                e = match(tok, b)
                try:
                    c = parse_cfg(tok[b + 3:match(tok, b + 2)] + [(')', 0, 0, 'p', 0)])
                except IndexError:
                    continue
                if inner:
                    out.append((e + 1, match(tok, stack[-1]) if stack else len(tok) - 1, c))
                else:
                    out.append((e + 1, extent(tok, e + 1), c))
        elif t == 'cfg_feature' and [x[0] for x in tok[i + 1:i + 6]] == ['!', '{', '#', '!', '[']:
            e = match(tok, i + 5)
            out.append((e + 1, match(tok, i + 2), parse_cfg(tok[i + 6:e] + [(')', 0, 0, 'p', 0)])))
        elif t in macros and i + 2 < len(tok) and tok[i + 1][0] == '!' and tok[i + 2][0] in OPEN:
            out.append((i + 2, match(tok, i + 2), macros[t]))
        elif t == 'mod' and kind == 'id' and i + 2 < len(tok) and tok[i + 2][0] == ';':
            paths, k = [], i - 1
            while k > 0 and tok[k][0] not in (';', '}', '{'):
                if tok[k][0] == 'path' and tok[k + 1][0] == '=':
                    if tok[k - 1][0] == '[':
                        paths = [(tok[k + 2][0].strip('"'), [])]
                    else:  # #[cfg_attr(cond, path = "..")]
                        b = k
                        while tok[b][0] != 'cfg_attr':
                            b -= 1
                        cond = parse_cfg(tok[b + 2:k - 1] + [(')', 0, 0, 'p', 0)])
                        paths.append((tok[k + 2][0].strip('"'), [cond]))
                k -= 1
            mods.append((tok[i + 1][0].removeprefix('r#'), paths, i))
        elif t == 'include' and i + 4 < len(tok) and tok[i + 1][0] == '!' and tok[i + 3][3] == 'str' and tok[i + 3][0].endswith('.rs"'):
            mods.append((None, [(tok[i + 3][0].strip('"'), [])], i))
    return out, mods


def cfg_macros(files):
    """Macros `m!{..}` with one arm that puts the same #[cfg] or #![cfg] in front of the input."""
    found = {}
    for tok in files:
        for i, t in enumerate(tok):
            if t[0] == 'macro_rules' and i + 3 < len(tok) and tok[i + 1][0] == '!':
                name, body = tok[i + 2][0], tok[i + 3:match(tok, i + 3) + 1]
                text = ' '.join(x[0] for x in body)
                n = re.fullmatch(r'\{ \( \$ \( \$ (\w+) : (?:item|tt|stmt) \) \* \) => \{ \$ \( (?:# \[ cfg_attr .*? \] )?'
                                 r'# \[ cfg \( (.*?) \) \] (?:# \[ (?:cfg_attr|doc) .*? \] )?\$ \1 \) \*(?: ;)? \}(?: ;)? \}', text)
                # hyper: cfg_client! { .. } hands its input to cfg_feature! { #![cond] .. }
                n = n or re.fullmatch(r'\{ \( \$ \( \$ (\w+) : (?:item|tt) \) \* \) => \{ cfg_feature ! \{ # ! \[ (.*?) \] '
                                      r'\$ \( \$ \1 \) \* \} \}(?: ;)? \}', text)
                if n and ' ] ' not in n[2]:
                    found[name] = None if name in found else parse_cfg(lex(n[2] + ' )'))
    return {k: v for k, v in found.items() if v}


def gates(root, lib='src/lib.rs'):
    """{file: (tokens, [(first token, last token, cfg)])}; file names are relative to the crate root."""
    cache, res = {}, {}

    def tokens(name):
        if name not in cache:
            try:
                cache[name] = lex((root / name).read_text(encoding='utf8'))
            except (OSError, ValueError):
                cache[name] = None
        return cache[name]
    macros = cfg_macros([t for t in (tokens(str(p.relative_to(root))) for p in sorted((root / 'src').rglob('*.rs'))) if t])
    visits, todo = {}, [(lib, [], True)]
    while todo:
        name, outer, owner = todo.pop()
        tok = tokens(name)
        if tok is None or outer in visits.setdefault(name, []):
            continue
        visits[name].append(outer)
        own, mods = spans(tok, macros)
        res[name] = (tok, own)
        head, _, base = name.rpartition('/')
        for mod, paths, at in mods:
            chain, depth = [], []
            for k in range(at):
                if tok[k][3] == 'p' and tok[k][0] == '{':
                    depth.append(tok[k - 1][0] if k > 1 and tok[k - 2][0] == 'mod' else None)
                elif tok[k][3] == 'p' and tok[k][0] == '}' and depth:
                    depth.pop()
            here = head if base in ('mod.rs', lib.rpartition('/')[2]) or owner == 'path' else f'{head}/{base[:-3]}'
            here = '/'.join([here, *[d for d in depth if d]])
            cond = outer + [c for a, b, c in own if a <= at <= b]
            named = [(f'{head}/{p}', c) for p, c in paths]
            for cand, extra in named or [(f'{here}/{mod}.rs', []), (f'{here}/{mod}/mod.rs', [])]:
                cand = re.sub(r'(^|/)\./', r'\1', cand)
                while '/../' in cand:
                    cand = re.sub(r'[^/]+/\.\./', '', cand, count=1)
                if (root / cand).is_file():
                    todo.append((cand, cond + extra, 'path' if paths else True))
    for name, chains in visits.items():  # a file that several `mod` lines name holds under any of their conditions
        if [] not in chains:
            tok, own = res[name]
            conds = chains[0] if len(chains) == 1 else [('any', *[('all', *c) for c in chains])]
            res[name] = tok, own + [(0, len(tok) - 1, c) for c in conds]
    return res


FACTS = {('unix', None): True, ('windows', None): False, ('test', None): False, ('doctest', None): False, ('doc', None): False,
         ('miri', None): False, ('docsrs', None): False, ('debug_assertions', None): False}
KEYS = {'target_os': {'linux'}, 'target_arch': {'x86_64'}, 'target_env': {'gnu'}, 'target_family': {'unix'},
        'target_pointer_width': {'64'}, 'target_endian': {'little'}, 'panic': {'unwind'}, 'target_vendor': {'unknown'}}


def value(c, feats):
    """True, False or None for a cfg under the feature states `feats` ({name: bool})."""
    op = c[0]
    if op == '=':
        if c[1] == 'feature':
            return feats.get(c[2])
        if c[1] in KEYS and c[2] is not None:
            return c[2] in KEYS[c[1]]
        return FACTS.get((c[1], c[2]))
    v = [value(x, feats) for x in c[1:]]
    if op == 'not':
        return None if v[0] is None else not v[0]
    if op == 'all':
        return False if False in v else None if None in v else True
    if op == 'any':
        return True if True in v else None if None in v else False
    return None


def names(c):
    return {c[2]} if c[0] == '=' and c[1] == 'feature' else set().union(*[names(x) for x in c[1:] if isinstance(x, tuple)]) \
        if c[0] != '=' else set()


def decide(conds, known):
    """Feature states that follow when all of `conds` hold, given the `known` states."""
    out, c = {}, ('all', *conds)
    for f in sorted(names(c) - set(known)):
        yes, no = value(c, {**known, f: True}), value(c, {**known, f: False})
        if no is False and yes is not False:
            out[f] = True
        if yes is False and no is not False:
            out[f] = False
    return out


def at(gated, name, line, column):
    """The cfg expressions around the token at a Location, or None if no token starts there."""
    if name not in gated:
        return None
    tok, own = gated[name]
    hits = [i for i, t in enumerate(tok) if t[1] == line and column in (t[2], t[2] + t[4])]
    conds = [[c for a, b, c in own if a <= i <= b] for i in hits]
    return conds[0] if conds and all(c == conds[0] for c in conds) else None
