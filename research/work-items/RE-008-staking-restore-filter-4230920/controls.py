"""Negative codegen and relocation checks for the restore predicate."""
import census as c

source = (c.HERE / 'probe.rs').read_bytes()
built = c.build(source)
body, fields = built[c.SCAN][:2]
placed = c.place(c.SCAN, body, fields)
for index, bad in enumerate([0x34, 4, 'bcmp', 0]):
    first = list(fields[0])
    first[index] = bad
    try:
        c.place(c.SCAN, body, [tuple(first)] + fields[1:])
    except ValueError as exc:
        c.check(str(exc) == 'relocation', 'unexpected rejection')
    else:
        raise AssertionError('accepted altered relocation')
c.check(source.count(b'!retired.contains(k)') == 1, 'predicate')
changed = c.build(source.replace(b'!retired.contains(k)', b'retired.contains(k)'))
other, relocations = changed[c.SCAN][:2]
c.check(len(other) != len(body), 'reversed membership extent')
print('reversed retired membership', len(other), 'bytes', c.sha(other))
print('PASS four relocation metadata controls')
