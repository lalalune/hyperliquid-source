# for packet scripts in a tree of links: a packet that is a link to the checkout still counts as inside the tree
import os, pathlib
_in, _r0 = pathlib.PurePath.is_relative_to, os.environ.get('R0')
if _r0: pathlib.PurePath.is_relative_to = lambda s, *o: _in(s, *o) or _in(s, _r0)
_rel = pathlib.PurePath.relative_to
def rel(s, o, *a, **k):
    try: return _rel(s, o, *a, **k)
    except ValueError:
        if _r0 and _in(s, _r0): return _rel(s, _r0)
        raise
if _r0: pathlib.PurePath.relative_to = rel
