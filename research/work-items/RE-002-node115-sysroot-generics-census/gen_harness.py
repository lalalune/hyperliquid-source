"""Generate harness/sg_lib/src/lib.rs from lib_template.rs: sort and VecDeque element types.

Only std types are used, so instantiated bodies contain sysroot code alone. Element types
are search inputs, not evidence.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent

INTS = ['u8', 'u16', 'u32', 'u64', 'u128', 'usize', 'i8', 'i16', 'i32', 'i64', 'i128', 'isize']
SORT_TYPES = (INTS + ['char', 'bool', '()', 'String', 'Vec<u8>', 'Vec<u64>', '&\'static str', 'Option<u64>',
                       'Option<u32>', 'Option<String>']
              + [f'({a}, {b})' for a in ('u8', 'u16', 'u32', 'u64', 'u128', 'i64', 'usize') for b in
                 ('u8', 'u16', 'u32', 'u64', 'u128', 'i64', 'usize')]
              + [f'({a}, {b}, {c})' for a, b, c in [('u64', 'u64', 'u64'), ('u32', 'u32', 'u32'), ('u64', 'u32', 'u32'),
                                                     ('u32', 'u64', 'u64'), ('u64', 'u64', 'u32'), ('u8', 'u64', 'u64')]]
              + ['(String, u64)', '(u64, String)', '(String, String)', '(String, u32)', '(u32, String)',
                 '([u8; 20], u64)', '(u64, [u8; 20])', '([u8; 32], u64)', '(u64, [u8; 32])']
              + [f'[u8; {n}]' for n in range(1, 65)] + [f'[u16; {n}]' for n in range(2, 17)]
              + [f'[u32; {n}]' for n in range(2, 17)] + [f'[u64; {n}]' for n in range(2, 9)])


def elem(size, align):
    unit = {1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64'}[align]
    return f'[{unit}; {size // align}]'


def main():
    calls = [f'    pin_sorts::<{t}>();' for t in SORT_TYPES]
    sizes = sorted(set(range(1, 257)) | set(range(264, 1025, 8)))
    deque = []
    for s in sizes:
        for a in (1, 2, 4, 8):
            if s % a == 0:
                deque.append(elem(s, a))
    drop_types = ['String', 'Vec<u8>', 'Vec<u64>', 'Box<str>', 'Box<[u8]>', 'Option<String>', 'Option<Vec<u64>>',
                  'std::sync::Arc<str>', 'std::sync::Arc<u64>', '(String, u64)', '(u64, String)', '(String, String)',
                  '(Vec<u8>, u64)', '(String, u32)', '(u32, String)']
    drop_types += [f'{s}<{n}>' for s in ('SW', 'WS', 'VW', 'WV') for n in range(0, 30)]
    deque += drop_types
    calls += [f'    pin_deque::<{t}>();' for t in deque]
    lib = (HERE / 'lib_template.rs').read_text().replace('// CALLS', '\n'.join(calls))
    (HERE / 'harness/sg_lib/src/lib.rs').write_text(lib)
    print(len(SORT_TYPES), 'sort types,', len(deque), 'deque element types')


if __name__ == '__main__':
    main()
