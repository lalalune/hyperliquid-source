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


def own_placements(root, registry, prefix):
    """Recognize pinned placements and archived inputs for this census only."""
    from hashlib import sha256
    from json import loads

    result = set()
    checked = {}
    windows = list(registry['windows'])
    for shard in registry.get('shards', ()):
        windows += loads((root / shard).read_bytes())['windows']
    for w in windows:
        prior = w.get('prior_candidate')
        if not prior or not w['id'].startswith(prefix):
            continue
        sources = [(w['evidence'], w['source']['body_sha256'])]
        # A linked body can replace an earlier partial placement with its
        # own archived input. Only follow the same registered FDE.
        while prior.get('prior_candidate') and all(
            prior.get(key) == w[key] for key in ('id', 'start', 'end', 'target_body_sha256')
        ):
            sources.append((prior['evidence'], prior['source']['body_sha256']))
            prior = prior['prior_candidate']
        sources.append((prior.get('path'), w['target_body_sha256']))
        for path, digest in sources:
            if not path:
                continue
            file = root / path
            if path not in checked:
                checked[path] = sha256(file.read_bytes()).hexdigest() == registry['evidence_sha256'].get(path)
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
    from json import loads

    if not prefix:
        raise ValueError('empty census window prefix')
    windows = list(registry['windows'])
    for shard in registry.get('shards', ()):
        windows += loads((root / shard).read_bytes())['windows']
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
