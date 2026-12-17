"""Check private ThinLTO names in the Wave 5 and Wave 13 JSON probes."""
import re


# Only the decimal promotion ID may vary. Retain the Rust hash, anonymous
# constant index and all evidence of which names share a promotion ID.
NAME = rb'(?:_ZN[.$a-zA-Z0-9_]+17h[0-9a-f]{16}E|anon\.[0-9a-f]{32}\.[0-9]+)\.llvm\.'
PROMOTED = re.compile(rb'"(' + NAME + rb')(0|[1-9][0-9]{0,19})"')


def same_symbol(expected, observed):
    if expected == observed:
        return True
    a, b = (PROMOTED.fullmatch(b'"' + name.encode() + b'"') for name in (expected, observed))
    return bool(a and b and a[1] == b[1] and max(int(a[2]), int(b[2])) < 2**64)


def check_report(expected, observed):
    def indexed(data):
        ids = {}

        def index(match):
            if int(match[2]) >= 2**64:
                raise ValueError("ThinLTO promotion ID out of range")
            # A null byte cannot occur literally in the original JSON.
            return b'"' + match[1] + b'\0' + str(ids.setdefault(match[2], len(ids))).encode() + b'"'

        return PROMOTED.sub(index, data), list(ids)

    original, before = indexed(expected)
    rebuilt, after = indexed(observed)
    if original != rebuilt:
        raise ValueError("linked-comparison.json differs")
    for a, b in zip(before, after, strict=True):
        if a != b:
            print("ThinLTO promotion ID", a.decode(), "->", b.decode())
