"""Check a packet's generated files against the tree after later registrations.

A packet's verify.py rebuilds its bodies, its records and the registry rows it
once wrote. Bodies and records must still be the same bytes. The registry is
shared: its JSON layout changes, other packets add rows, owners are corrected,
and a later packet can replace a row by a better comparison of the same
function and keep the old row as its `prior_candidate`. None of that is a
defect of the older packet, so registry files are compared by content.
"""
import json

def _strict_json_loads(s, **_kw):
    """json.loads that also rejects duplicate keys, NaN/Infinity and overflow."""
    def _pairs(pairs):
        obj = {}
        for _k, _v in pairs:
            if _k in obj:
                raise ValueError("duplicate JSON object key: %r" % (_k,))
            obj[_k] = _v
        return obj
    def _const(name):
        raise ValueError("non-standard JSON constant: %s" % (name,))
    def _float(text):
        _v = float(text)
        if _v != _v or _v in (float("inf"), float("-inf")):
            raise ValueError("JSON number out of range: %s" % (text,))
        return _v
    _kw.setdefault("object_pairs_hook", _pairs)
    _kw.setdefault("parse_constant", _const)
    _kw.setdefault("parse_float", _float)
    try:
        return json.loads(s, **_kw)
    except json.JSONDecodeError:
        raise
    except ValueError as _e:
        _doc = s.decode("utf-8", "replace") if isinstance(s, (bytes, bytearray)) else (s if isinstance(s, str) else "")
        raise json.JSONDecodeError(str(_e), _doc, 0) from _e


def _strict_json_load(fp, **_kw):
    return _strict_json_loads(fp.read(), **_kw)


from pathlib import Path

from byte_progress import compare, digest, load_registry, loads_evidence
from elf_index import sections

ROOT = Path(__file__).resolve().parents[1]
INDEX = 'research/byte-windows.json'
SHARDS = 'research/byte-windows/'
NODE = 'artifacts/node/115/hl-node'
# Owner corrections edit these two fields in place; they are not measurements.
OWNER = ('component', 'dependency')
INTERVAL = ('id', 'target', 'start', 'end', 'target_body_sha256')

_cache = {}


def _read(path):
    if path not in _cache:
        _cache[path] = (ROOT / path).read_bytes()
    return _cache[path]


def _records(path):
    key = path, 'json'
    if key not in _cache:
        _cache[key] = loads_evidence(_read(path))
    return _cache[key]


def _target(row):
    key = NODE, 'text'
    if key not in _cache:
        _cache[key] = next(s for s in sections(_read(NODE)) if s['name'] == '.text')
    text = _cache[key]
    begin = text['offset'] + row['start'] - text['address']
    body = _read(NODE)[begin:begin + row['end'] - row['start']]
    if digest(body) != row['target_body_sha256']:
        raise ValueError(f"{row['id']}: target bytes differ")
    return body


def measure(row):
    """Compare one row's stored body with the #115 bytes again."""
    if 'comparison_mode' in row:
        raise ValueError(f"{row['id']}: not an aligned comparison")
    source = row['source']
    data = _read(source['path'])
    if source.get('encoding') == 'hex':
        data = bytes.fromhex(data.decode('ascii'))
    begin = source.get('offset', 0)
    body = data[begin:begin + source.get('length', row['end'] - row['start'])]
    if digest(body) != source['body_sha256']:
        raise ValueError(f"{row['id']}: source bytes differ")
    fields = []
    if row.get('relocations'):
        fields = _records(row['relocations']['path'])
        for key in row['relocations']['pointer']:
            fields = fields[key]
        if isinstance(fields, dict):
            fields = [fields]
    return compare(body, _target(row), fields)


def previous(row, live=None):
    """The row that `row` replaced. Refused unless `live` compares no worse.

    `live` is the registered row at the top of the history, `row` itself by default.
    A row between the two can have been worse than an older one for a while.
    """
    live = live or row
    prior = row.get('prior_candidate')
    if not isinstance(prior, dict):
        raise ValueError(f"{row['id']}: the older comparison is gone")
    for key in INTERVAL:
        if row[key] != prior[key]:
            raise ValueError(f"{row['id']}: {key} differs from the older comparison")
    if 'comparison_mode' in prior:
        # A partial candidate gives way only to a complete comparison.
        if not measure(live)['relocation_qualified']:
            raise ValueError(f"{row['id']}: a partial comparison was replaced by a body that differs")
        return prior
    new, old = measure(live), measure(prior)
    if (new['raw_equal_bytes'] < old['raw_equal_bytes']
            or old['relocation_qualified'] and not new['relocation_qualified']):
        raise ValueError(f"{row['id']}: worse than the comparison it replaced")
    return prior


def packet_row(row, packet):
    """The row whose evidence lies in the folder `packet` of research/work-items."""
    live = row
    while not row['evidence'].startswith(f'research/work-items/{packet}/'):
        row = previous(row, live)
    return row


def compiler_shard(path, packet):
    """Recover each original row in order, checking later placements against the target."""
    live = loads_evidence(path.read_bytes())
    return {**live, "windows": [packet_row(row, packet) for row in live["windows"]]}


def as_registered(rows, packet):
    """Registry rows, with those that `packet` once registered as it left them."""
    prefix = f'research/work-items/{packet}/'
    result = []
    for row in rows:
        older = row
        # A row with another id is another packet's own window, not a new version of this one.
        while (not older['evidence'].startswith(prefix) and 'evidence' in older.get('prior_candidate', {})
               and older['prior_candidate'].get('id') == row['id']):
            older = older['prior_candidate']
        result.append(packet_row(row, packet) if older['evidence'].startswith(prefix) else row)
    return result


def _own(row):
    return {k: v for k, v in row.items() if k not in OWNER}


def kept(live, expected):
    """True if `live` is the expected row, or a no worse row that keeps it."""
    row = live
    while _own(row) != _own(expected):
        if 'prior_candidate' not in row:
            return False
        row = previous(row, live)
    return True


def unchanged(file, data):
    """True if `file` still holds what the packet generated as `data`."""
    name, live = Path(file).as_posix(), Path(file).read_bytes()
    if live == data:
        return True
    if name != INDEX and not name.startswith(SHARDS):
        return False
    live, expected = loads_evidence(live), _strict_json_loads(data)
    if name == INDEX:
        return live == expected
    rows = {row['id']: row for row in live['windows']}
    if len(rows) != len(live['windows']) or live['schema_version'] != expected['schema_version']:
        return False
    if any(row['id'] not in rows for row in expected['windows']):
        # A replacement can be registered in the shard of its own packet.
        rows = {row['id']: row for row in load_registry(ROOT)['windows']}
    return all(row['id'] in rows and kept(rows[row['id']], row) for row in expected['windows'])
