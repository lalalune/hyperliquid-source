"""Check compiler symbol identity per build, including dependent section names."""
import copy
import hashlib
import json
import re

OLD_SHA = '8badf1b6b18dabff55a5f8fab0deaebe6d4efe3628298a06112ceb73266ffeb5'
ROOT = '_ZN4core3ptr46drop_in_place$LT$node115_error_drop..Error$GT$17h'
IO = '_ZN4core3ptr42drop_in_place$LT$std..io..error..Error$GT$17h'
NESTED = '_ZN4core3ptr46drop_in_place$LT$node115_error_drop..tm..T$GT$17h'
CALLS = {309: IO, 390: IO, 453: IO, 498: NESTED, 768: NESTED}
TABLES = {32: 0, 83: 0x270, 367: 0x368, 429: 0x2d8}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def archived(here):
    raw = (here / 'comparison.json').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == OLD_SHA, 'altered historical report')
    report = json.loads(raw)
    require((json.dumps(report, indent=1) + '\n').encode() == raw, 'archive serialization')
    return report


def graph(document):
    """Extract only the three variable suffixes after validating all 22 uses."""
    result = copy.deepcopy(document)
    obj, = result['objects']
    record, = result['records']
    primary, nested = result['helpers']
    names = {}
    for stem, row, size in [(ROOT, obj, 842), (IO, primary, 209), (NESTED, nested, 226)]:
        name = row['symbol']
        require(re.fullmatch(re.escape(stem) + r'[0-9a-f]{16}E', name)
                and len(bytes.fromhex(row['body'])) == size, 'wrong function role')
        names[stem] = name
    require(len({name[-17:] for name in names.values()}) == 3, 'aliased disambiguators')
    require(record['symbol'] == obj['symbol'] and record['relocations'] == obj['relocations'],
            'placed and unplaced references disagree')
    for row in (primary, nested):
        plan = ['_rjem_sdallocx'] * (4 if row is primary else 3) + ['_Unwind_Resume']
        require([r['symbol'] for r in row['relocations']] == plan, 'helper imports')
    for row in (obj, record):
        seen = set()
        for field in row['relocations']:
            off = field['offset']
            require(off not in seen, 'duplicate field')
            seen.add(off)
            if off in CALLS:
                stem = CALLS[off]
                require(field['kind'] == 4 and field['addend'] == -4
                        and field['symbol'] == '.text.' + names[stem], 'different helper')
                field['symbol'] = '.text.' + stem
            elif off in TABLES:
                suffix = f'+{TABLES[off]:#x}'
                require(field['kind'] == 2 and field['addend'] + 4 == TABLES[off]
                        and field['symbol'] == '.rodata.' + names[ROOT] + suffix,
                        'different table owner or offset')
                field['symbol'] = '.rodata.' + ROOT + suffix
            else:
                require(field['symbol'] == ('_Unwind_Resume' if off == 838 else '_rjem_sdallocx'),
                        'unexpected import')
        require(len(seen) == 16 and set(CALLS) | set(TABLES) <= seen, 'operand inventory')
        row['symbol'] = ROOT
    primary['symbol'], nested['symbol'] = IO, NESTED
    return names, result


def controls(report):
    # Break just one spelling while preserving a syntactically valid suffix.
    count = 0
    for where in ('objects', 'records', 'helpers'):
        for i, row in enumerate(report[where]):
            for j in [None] + [i for i, field in enumerate(row['relocations'])
                               if '17h' in field['symbol']]:
                bad = copy.deepcopy(report)
                entry = bad[where][i]
                if j is not None:
                    entry = entry['relocations'][j]
                name = entry['symbol']
                pos = name.index('17h') + 3
                entry['symbol'] = name[:pos] + ('1' if name[pos] == '0' else '0') + name[pos+1:]
                try:
                    graph(bad)
                except ValueError:
                    count += 1
                else:
                    raise ValueError('accepted mismatched suffix')
    require(count == 22, 'incorrect spelling-control count')
    return count
