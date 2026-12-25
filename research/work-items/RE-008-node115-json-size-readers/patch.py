#!/usr/bin/env python3
"""patch.py SRC_DIR: keep two JSON error cleanups addressed next to the readers."""
import sys
from pathlib import Path

EDITS = {
    'lib.rs': [('fn each(b: &[u8]) {\n', '''fn each(b: &[u8]) {
    // Their addresses stay visible, so LLVM keeps the pointer argument of both cleanups.
    std::hint::black_box(std::ptr::drop_in_place::<Result<(), serde_json::Error>> as unsafe fn(_));
    std::hint::black_box(std::ptr::drop_in_place::<serde_json::Error> as unsafe fn(_));
''')],
}


def main():
    for name, edits in EDITS.items():
        path = Path(sys.argv[1]) / name
        text = path.read_text()
        for old, new in edits:
            if text.count(old) != 1:
                raise SystemExit(f'{path}: expected one {old!r}')
            text = text.replace(old, new)
        path.write_text(text)


if __name__ == '__main__':
    main()
