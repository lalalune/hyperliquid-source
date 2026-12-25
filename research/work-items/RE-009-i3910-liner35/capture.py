"""Extract compiler-only ET_REL sections, symbols, RELA and frame metadata."""
from hashlib import sha256
from pathlib import Path
import json

from unwind_compare_115 import Object, require

HERE = Path(__file__).resolve().parent


def sha(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=1) + '\n').encode()


def unwind(frame):
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in frame.items() if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}


REJECTION = 'research/work-items/RE-012-node115-node-runtime-rejection-task/compiled.json'
FRESH = {
    'open': ('open', 'daily.daily.', '10open_daily', 874),
    'once_force': ('open', 'daily.daily.', 'Once15call_once_force', 102),
    'once_shim': ('open', 'daily.daily.', 'call_once$u7b$$u7b$vtable', 102),
    'string': ('open', 'daily.daily.', '3fmt7Display3fmt', 20),
    'retry_variant': ('open', 'daily.backend.', '7backend5retry', 892),
    'hourly': ('hourly', 'daily.daily.', '11into_hourly', 883),
    'general_error': ('hourly', 'daily.daily.', 'drop_in_place$LT$std..io..error..Error$GT$', 209),
    'anyhow_drop': ('hourly', 'daily.daily.', 'drop_in_place$LT$anyhow..Error$GT$', 8),
    'registration_drop': ('hourly', 'daily.daily.', 'drop_in_place$LT$backend..Registration$GT$', 79),
    'release_variant': ('hourly', 'daily.daily.', 'record_writer..RecordWriter$GT$', 133),
    'display': ('hourly', 'daily.daily.', 'RF$T$u20$as$u20$core..fmt..Display', 19),
    'isfile': ('hourly', 'daily.node115_base-', '7is_file', 291),
    'remove': ('hourly', 'daily.calendar.', '21remove_file_if_exists', 530),
    'day': ('hourly', 'daily.node115_base-', 'liner_date..Day$', 189),
    'hour': ('hourly', 'daily.node115_base-', 'liner_date..Hour$', 139),
    'ensure': ('writer', 'opener.opener.', '11ensure_dirs28', 115),
    'specific_error': ('writer', 'opener.opener.', 'drop_in_place$LT$std..io..error..Error$GT$', 173),
    'any_fmt': ('writer', 'opener.opener.', '10format_err', 58)
}


def reference(root, pointer):
    data = json.loads((root / pointer['path']).read_bytes())
    for key in pointer['pointer']:
        data = data[key]
    return data


def source_bytes(root, doc):
    data = (root / doc['path']).read_bytes()
    require(doc['encoding'] in ('binary', 'hex'), 'source encoding')
    if doc['encoding'] == 'hex':
        data = bytes.fromhex(data.decode())
    raw = data[doc['offset']:doc['offset']+doc['length']]
    require(sha(raw) == doc['body_sha256'], 'source hash')
    return raw


def archive(root):
    # Only retrieve already unlinked bytes, kinds, addends and field positions.
    # Never use stored destinations or linked bytes to generate a candidate.
    result = {}
    saved = json.loads((root / REJECTION).read_bytes())
    for key in ['writer', 'file', 'registration']:
        row = saved[key]
        result[key] = dict(raw=row['body'], provenance=REJECTION,
                           symbol='RE-012 rejection-task '+key+' drop',
                           fields=[[f['offset'], f['kind'], f['addend'], f['symbol']]
                                   for f in row['relocations']])
    sources = json.loads((HERE / 'sources.json').read_text())
    for key, refs in sources.items():
        body = source_bytes(root, refs['source'])
        fs = reference(root, refs['relocations'])
        result[key] = dict(raw=body.hex(), provenance=refs['source']['path'],
                           disjoint=int(refs['disjoint'], 16), symbol=key,
                           fields=[[f['offset'], f.get('kind', f.get('type')), f['addend'], '']
                                   for f in fs])
    return result


def extract(path):
    objects, rows, constants = {}, {}, {}
    for mode in ('open', 'hourly', 'writer'):
        for loc in sorted((path / mode).glob('*.o')):
            if not any(mode == m and loc.name.startswith(pre) for m, pre, _, _ in FRESH.values()):
                continue
            o = Object(loc.read_bytes())
            for names, sec, offset, n in o.functions():
                for key, (m, pre, token, length) in FRESH.items():
                    if (mode != m or not loc.name.startswith(pre) or n != length or
                            not any(token in name for name in names)):
                        continue
                    require(key not in rows, 'duplicate compiler selection '+key)
                    symbol, = [name for name in names if token in name]
                    body = o.section(sec)
                    require(offset == 0 and n == len(body), 'whole compiler section')
                    origin = str(loc.relative_to(path))
                    objects[origin] = sha(o.data)
                    fields = []
                    for k, (kind, ref, add) in sorted(o.relocations(sec).items()):
                        _, _, idx, start, size = o.syms[ref]
                        name = o.symbol(ref)
                        require(kind in (2, 4, 9) and body[k:k+4] == bytes(4), 'unapplied ELF field')
                        fields.append([k, kind, add, name])
                        if key not in ('ensure', 'hourly', 'open') or kind != 2:
                            continue
                        section = o.section_name(idx)
                        if not section.startswith(('.rodata.', '.data.rel.ro.')):
                            continue
                        value = o.section(idx)[start:start+size if size else None]
                        refs = []
                        for off, (t, j, delta) in sorted(o.relocations(idx).items()):
                            require(t == 1 and value[off:off+8] == bytes(8), 'RELA absolute')
                            _, _, sub, loc0, _ = o.syms[j]
                            if o.section_name(sub).startswith('.rodata.'):
                                payload = o.section(sub)[loc0+delta:].split(b'\0')[0]
                                refs.append([off, 'path', payload.decode()])
                            else:
                                require(not loc0 and not delta, 'method start')
                                refs.append([off, 'method', o.symbol(j)])
                        constants[key+str(k)] = dict(raw=value.hex(), refs=refs,
                                                      section=section, start=start, size=size)
                    rows[key] = dict(symbol=symbol, section=sec, raw=body.hex(), fields=fields,
                                     object=origin, unwind=unwind(o.frame(sec, 0)))
    require(rows.keys() == FRESH.keys(), 'missing functions '+str(set(FRESH)-set(rows)))
    return dict(functions=rows, constants=constants, objects=objects,
                rust='1.95.0-x86_64-unknown-linux-gnu', inputs=sha((HERE / 'INPUTS.sha256').read_bytes()))
