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


def _contained(root, relative, what):
    """Join a registry-recorded path to root, refusing escapes.

    Census callers hand this module the raw byte-windows index, so shard
    and evidence paths are registry data, not trusted constants: a
    ``..``/absolute/backslash spelling (or a symlinked parent) would
    otherwise read -- and, for evidence, authenticate -- files the
    repository does not hold. Links that stay inside root remain usable.
    """
    from pathlib import Path, PureWindowsPath

    if (not isinstance(relative, str) or not relative
            or '\\' in relative
            or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in relative)):
        raise ValueError(f'invalid census {what} path: {relative!r}')
    path = Path(relative)
    windows = PureWindowsPath(relative)
    if (path.is_absolute() or windows.is_absolute() or windows.drive
            or '..' in path.parts or not path.parts):
        raise ValueError(f'census {what} path escapes repository root: {relative}')
    root = Path(root).resolve()
    candidate = root / path
    resolved = candidate.resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f'census {what} path escapes repository root: {relative}')
    return candidate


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
    # Case-folded spellings are one file on a case-insensitive host, so a
    # repeat under either spelling would double-count its windows there.
    folded = [shard.casefold() if isinstance(shard, str) else None for shard in shards]
    if len(set(folded)) != len(folded):
        raise ValueError('duplicate shard in census registry')
    windows = list(registry['windows'])
    for row in windows:
        _check_row(row, 'registry index')
    for shard in shards:
        path = _contained(root, shard, 'shard')
        if not path.is_file():
            raise ValueError(f'missing census registry shard: {shard}')
        try:
            data = loads(path.read_bytes(), object_pairs_hook=_unique_object)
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
    ids = [row['id'] for row in windows]
    if len(set(ids)) != len(ids):
        raise ValueError('duplicate window id in census registry')
    return windows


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
        if evidence is not None and not isinstance(evidence, str):
            raise ValueError(f'census placement evidence is not a path: {window["id"]}')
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
    if path is not None and not isinstance(path, str):
        raise ValueError(f'census placement path is not a path: {window["id"]}')
    sources.append((path, window['target_body_sha256']))
    return sources


def own_placements(root, registry, prefix):
    """Recognize pinned placements and archived inputs for this census only."""
    from hashlib import sha256
    from pathlib import Path

    evidence_sha256 = registry.get('evidence_sha256') if isinstance(registry, dict) else None
    if evidence_sha256 is not None and (
            not isinstance(evidence_sha256, dict)
            or not all(isinstance(k, str) and _is_digest(v)
                       for k, v in evidence_sha256.items())):
        raise ValueError('invalid census registry: evidence_sha256 must map paths to digests')
    result = set()
    checked = {}
    for w in _windows(root, registry):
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
    if not prefix:
        raise ValueError('empty census window prefix')
    windows = _windows(root, registry)
    code = sorted((w['start'], w['end'], w['id'], w['target_body_sha256']) for w in windows
                  if w.get('target', 'node115') == 'node115')
    result = {}
    reach = -1
    for i, (start, end, wid, digest) in enumerate(code):
        before = reach > start
        reach = max(reach, end)
        after = i + 1 < len(code) and code[i + 1][0] < end
        if wid.startswith(prefix) and not before and not after:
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
