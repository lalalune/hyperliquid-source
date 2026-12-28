"""Identify packet records that describe only disassembly of the target ELF."""

# Both exports have an instruction listing and a digest of the target. Exact
# field sets keep entries with additional source or build evidence in the scan.
_DISASSEMBLY_FIELDS = (
    frozenset({"start", "end", "fileOffset", "bytes", "sha256", "instructions",
               "ripReferences", "gnuBytePartitionEqual"}),
    frozenset({"start", "end", "fde", "fileOffset", "size", "sha256",
               "instructionCount", "instructions"}),
    # Raw target-byte listing of an FDE (RE-009 dvp native observations).
    frozenset({"start", "end", "fde", "bytes"}),
    # Function-order census of a whole crate range (RE-002 #11391 object
    # order): counts and object cut points over thousands of FDEs. It
    # compares no body and claims no window.
    frozenset({"window", "start", "end", "functions", "named", "padding",
               "misfits", "passes", "objects"}),
)


def is_target_disassembly(record):
    return record.keys() in _DISASSEMBLY_FIELDS


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate key in census registry shard: {key}')
        result[key] = value
    return result


def _canonical_path(relative, what):
    """The one canonical spelling of a registry-recorded path.

    Shard paths, placement evidence paths and ``evidence_sha256`` keys
    all identify a file by this spelling (the identity
    ``artifacts.canonical_manifest_path`` enforces for manifest
    entries). A respelling -- ``./research/x``, ``research//x``,
    ``research/./x``, a trailing slash, a backslash or drive/ADS colon
    that only separates on Windows, a segment Windows strips trailing
    dots/spaces from -- used to pass containment, find the file, then
    miss the exact ``evidence_sha256`` lookup, so an authenticated
    placement silently dropped out of the census instead of failing.
    Refuse respellings rather than normalize them.
    """
    if (type(relative) is not str or not relative
            or '\\' in relative or ':' in relative
            or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in relative)):
        raise ValueError(f'invalid census {what} path: {relative!r}')
    parts = relative.split('/')
    if any(part in ('', '.', '..') or part != part.strip()
           or part != part.rstrip('.') for part in parts):
        raise ValueError(f'invalid census {what} path: {relative!r}')
    return relative


def _path_key(relative, what):
    """Identity key for duplicate detection across path spellings.

    Case-folded spellings are one file on a case-insensitive host, and
    NFC/NFD spellings are one file on a normalization-insensitive
    host, so both are duplicates there even though POSIX keeps them
    distinct (``artifacts.manifest_path_key``).
    """
    from unicodedata import normalize

    return normalize('NFC', _canonical_path(relative, what).casefold())


def _check_prefix(prefix):
    """One window-prefix identity for both census helpers.

    ``owned_repeat_extents`` refused an empty prefix while
    ``own_placements`` accepted it and claimed every prior-candidate
    window in the registry; a non-string prefix crashed with a bare
    TypeError (or, with no windows to scan, silently answered {}).
    """
    if type(prefix) is not str or not prefix:
        raise ValueError(f'invalid census window prefix: {prefix!r}')
    return prefix


def _contained(root, relative, what):
    """Join a registry-recorded path to root, refusing escapes.

    Census callers hand this module the raw byte-windows index, so shard
    and evidence paths are registry data, not trusted constants: a
    ``..``/absolute/backslash spelling (or a symlinked parent) would
    otherwise read -- and, for evidence, authenticate -- files the
    repository does not hold. Links that stay inside root remain usable.
    """
    from pathlib import Path

    path = Path(_canonical_path(relative, what))
    root = Path(root).resolve()
    candidate = root / path
    resolved = candidate.resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f'census {what} path escapes repository root: {relative}')
    return candidate


def _reject_constant(name):
    # NaN/Infinity are not JSON; a shard carrying one is not the
    # registry document its schema claims, wherever the token sits.
    raise ValueError(f'{name} is not JSON')


def _is_digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(ch in '0123456789abcdef' for ch in value))


def _check_row(row, where):
    if not isinstance(row, dict):
        raise ValueError(f'census registry row is not an object: {where}')
    if not isinstance(row.get('id'), str) or not row['id']:
        raise ValueError(f'census registry row without an id: {where}')
    if (type(row.get('start')) is not int or type(row.get('end')) is not int
            or not 0 <= row['start'] < row['end']):
        raise ValueError(f'census registry row with an invalid extent: {row["id"]}')
    if 'target' in row and (not isinstance(row['target'], str) or not row['target']):
        raise ValueError(f'census registry row with an invalid target: {row["id"]}')
    if row.get('target', 'node115') == 'node115' and not _is_digest(row.get('target_body_sha256')):
        raise ValueError(f'census registry row without a target digest: {row["id"]}')


def _check_data_row(row, where):
    if not isinstance(row, dict):
        raise ValueError(f'census registry data row is not an object: {where}')
    if not isinstance(row.get('id'), str) or not row['id']:
        raise ValueError(f'census registry data row without an id: {where}')
    if not isinstance(row.get('target'), str) or not row['target']:
        raise ValueError(f'census registry data row without a target: {row["id"]}')
    if (type(row.get('address')) is not int or type(row.get('size')) is not int
            or row['address'] < 0 or row['size'] <= 0
            or 'start' in row or 'end' in row):
        raise ValueError(f'census registry data row with an invalid extent: {row["id"]}')
    if row['target'] == 'node115' and not _is_digest(row.get('target_body_sha256')):
        raise ValueError(f'census registry data row without a target digest: {row["id"]}')


def _windows(root, registry):
    """Every registry window, through one validated reader.

    Both census helpers below used to re-read the shards themselves with
    plain ``json.loads``: a duplicated ``"windows"`` key silently dropped
    the shadowed rows from the census, a nested shard list was ignored
    (its windows never scanned, so an overlap with one read as a sole
    owned extent), a repeated shard double-counted its windows, and a
    malformed row crashed with a bare KeyError/TypeError -- or, for a
    missing id/target, was silently skipped. This applies the reader
    contract ``tools/byte_progress.py`` ``load_registry`` enforces to the
    same files, before either helper scans anything.
    """
    from json import loads

    if not isinstance(registry, dict) or not isinstance(registry.get('windows'), list):
        raise ValueError('invalid census registry: windows must be a list')
    if 'schema_version' in registry and not (type(registry['schema_version']) is int and registry['schema_version'] == 1):
        raise ValueError('unknown census registry schema')
    shards = registry.get('shards', [])
    if not isinstance(shards, list):
        raise ValueError('invalid census registry: shards must be a list')
    # Case-folded/NFC spellings are one file on a case-insensitive or
    # normalization-insensitive host, and a respelled shard
    # ('./research/x.json' beside 'research/x.json') is the same file
    # everywhere, so either repeat would double-count its windows.
    folded = [_path_key(shard, 'shard') for shard in shards]
    if len(set(folded)) != len(folded):
        raise ValueError('duplicate shard in census registry')
    windows = list(registry['windows'])
    for row in windows:
        _check_row(row, 'registry index')
    # Data windows are registry windows too: load_registry
    # materializes them from the index and every shard, and
    # load_coverage counts their extents against the same target
    # intervals as code windows. Dropping them here let a data
    # window overlapping (or reusing the id of) a code window read
    # as that window's sole ownership.
    data_windows = registry.get('data_windows', [])
    if not isinstance(data_windows, list):
        raise ValueError('invalid census registry: data_windows must be a list')
    data_windows = list(data_windows)
    for row in data_windows:
        _check_data_row(row, 'registry index')
    for shard in shards:
        path = _contained(root, shard, 'shard')
        if not path.is_file():
            raise ValueError(f'missing census registry shard: {shard}')
        try:
            data = loads(path.read_bytes(), object_pairs_hook=_unique_object,
                         parse_constant=_reject_constant)
        except ValueError as error:
            raise ValueError(f'invalid census registry shard {shard}: {error}') from None
        if not isinstance(data, dict) or not isinstance(data.get('windows'), list):
            raise ValueError(f'invalid census registry shard: {shard}')
        if not (type(data.get('schema_version')) is int and data['schema_version'] == 1):
            raise ValueError(f'unknown census registry shard schema: {shard}')
        if data.get('shards'):
            raise ValueError(f'nested shard list in census registry shard: {shard}')
        for row in data['windows']:
            _check_row(row, shard)
        windows += data['windows']
        shard_data = data.get('data_windows', [])
        if not isinstance(shard_data, list):
            raise ValueError(f'invalid census registry shard data_windows: {shard}')
        for row in shard_data:
            _check_data_row(row, shard)
        data_windows += shard_data
    ids = [row['id'] for row in windows + data_windows]
    if len(set(ids)) != len(ids):
        raise ValueError('duplicate window id in census registry')
    return windows, data_windows


def _placement_sources(window):
    """(evidence path, body digest) pairs for one prior-candidate chain."""
    prior = window['prior_candidate']
    if not isinstance(prior, dict):
        raise ValueError(f'census prior_candidate is not an object: {window["id"]}')
    sources = []
    current = window
    seen = set()
    while True:
        evidence = current.get('evidence')
        source = current.get('source')
        if evidence is not None:
            _canonical_path(evidence, 'evidence')
        if not isinstance(source, dict) or not _is_digest(source.get('body_sha256')):
            raise ValueError(f'census placement without a source digest: {window["id"]}')
        sources.append((evidence, source['body_sha256']))
        # A linked body can replace an earlier partial placement with its
        # own archived input. Only follow the same registered FDE.
        linked = current.get('prior_candidate')
        if not linked:
            break
        if not isinstance(linked, dict):
            raise ValueError(f'census prior_candidate is not an object: {window["id"]}')
        if id(linked) in seen:
            raise ValueError(f'census prior_candidate cycle: {window["id"]}')
        seen.add(id(linked))
        if not linked.get('prior_candidate') or not all(
                linked.get(key) == window[key]
                for key in ('id', 'start', 'end', 'target_body_sha256')):
            prior = linked
            break
        current = linked
    else:  # pragma: no cover - the loop always breaks or raises
        prior = current
    path = prior.get('path')
    if path is not None:
        _canonical_path(path, 'evidence')
    sources.append((path, window['target_body_sha256']))
    return sources


def own_placements(root, registry, prefix):
    """Recognize pinned placements and archived inputs for this census only."""
    from hashlib import sha256
    from pathlib import Path

    _check_prefix(prefix)
    evidence_sha256 = registry.get('evidence_sha256') if isinstance(registry, dict) else None
    if evidence_sha256 is not None:
        if not isinstance(evidence_sha256, dict) or not all(
                _is_digest(v) for v in evidence_sha256.values()):
            raise ValueError('invalid census registry: evidence_sha256 must map paths to digests')
        # Keys identify the authenticated file exactly: a respelled or
        # escaping key can never match a placement path, and two keys
        # naming one file under case-folded/NFC spellings would pin
        # two digests for it. Refuse both instead of silently
        # dropping every placement the map was meant to authenticate.
        keys = [_path_key(k, 'evidence') for k in evidence_sha256]
        if len(set(keys)) != len(keys):
            raise ValueError('invalid census registry: duplicate evidence_sha256 path')
    result = set()
    checked = {}
    for w in _windows(root, registry)[0]:
        if not w.get('prior_candidate') or not w['id'].startswith(prefix):
            continue
        if evidence_sha256 is None:
            raise ValueError('invalid census registry: evidence_sha256 is missing')
        for path, digest in _placement_sources(w):
            if not path:
                continue
            file = Path(root) / path
            if path not in checked:
                _contained(root, path, 'evidence')
                if not file.is_file():
                    raise ValueError(f'missing census evidence file: {path}')
                checked[path] = (sha256(file.read_bytes()).hexdigest()
                                 == evidence_sha256.get(path))
            if checked[path]:
                result.add((file, w['id'], w['start'], w['end'], digest))
    return result | _own_measurements(root, registry, prefix)


def _own_measurements(root, registry, prefix):
    """Relocation-wave rows that measure a window of this census again.

    A wave commits its comparison before its rows are registered, and archives
    the rows it replaces in previous.json. Such a row names the window by its
    registered id. It is no other claim when its extent and target digest are
    those of the registered window.
    """
    from json import loads
    from pathlib import Path

    own = {w['id']: w for w in _windows(root, registry)[0] if w['id'].startswith(prefix)}
    result = set()
    waves = Path(root) / 'research/work-items'
    for file in sorted([*waves.glob('*relocations-wave*/comparison.json'), *waves.glob('*relocations-wave*/previous.json')]):
        data = file.read_bytes()
        if prefix.encode() not in data:
            continue
        document = loads(data, object_pairs_hook=_unique_object)
        rows = document.get('windows' if file.name == 'previous.json' else 'records') if isinstance(document, dict) else None
        for row in rows if isinstance(rows, list) else []:
            w = own.get(row.get('id')) if isinstance(row, dict) else None
            if w and all(row.get(key) == w[key] for key in ('start', 'end', 'target_body_sha256')):
                digest = row.get('source_body_sha256', row.get('sha256', row['target_body_sha256']))
                result.add((file, w['id'], w['start'], w['end'], digest))
    return result



def owned_repeat_extents(root, registry, prefix):
    """Exact extents a later packet may re-measure without claiming them again.

    Work-item scans see every packet that measured a function, including
    packets that only recompiled an already-registered body as a helper or
    callee and registered nothing. Returns {(start, end): target body digest}
    for each node #115 registry window (every shard loaded) whose id carries
    this census's prefix and which no other registry window touches. Use with
    repeats_owned_window(); a different owner id, a second registry owner or a
    partial overlap stays a conflict.
    """
    _check_prefix(prefix)
    windows, data_windows = _windows(root, registry)
    # Data extents block sole ownership like code extents, but a
    # data window is never itself a repeat extent: only a code
    # window's exact extent may be re-measured as a repeat.
    code = sorted(
        [(w['start'], w['end'], w['id'], w['target_body_sha256'], True)
         for w in windows if w.get('target', 'node115') == 'node115']
        + [(w['address'], w['address'] + w['size'], w['id'],
            w['target_body_sha256'], False)
           for w in data_windows if w['target'] == 'node115'])
    result = {}
    reach = -1
    for i, (start, end, wid, digest, is_code) in enumerate(code):
        before = reach > start
        reach = max(reach, end)
        after = i + 1 < len(code) and code[i + 1][0] < end
        if is_code and wid.startswith(prefix) and not before and not after:
            result[(start, end)] = digest
    return result


_TARGET_DIGEST_FIELDS = ('target_body_sha256', 'target_sha256', 'placed_sha256')


def repeats_owned_window(repeats, row, start, end):
    """A peer row with exactly the extent of a sole, own registered window.

    Any target-body digest the row records must name the registered body.
    """
    digest = repeats.get((start, end))
    if digest is None:
        return False
    if isinstance(row, dict):
        for key in _TARGET_DIGEST_FIELDS:
            if key in row and row[key] != digest:
                return False
    return True


def copies_registered_row(row, owner):
    """A verbatim copy of the live registry row that holds a census window.

    The registry is the claim; a packet that lists the same row (for
    instance to cite an existing helper) repeats it. The copy must equal the
    registered row field for field, with or without its prior_candidate.
    """
    if not isinstance(row, dict) or not owner:
        return False
    return row == owner or row == {k: v for k, v in owner.items() if k != 'prior_candidate'}
