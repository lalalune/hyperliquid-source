"""Identify packet records that describe only disassembly of the target ELF."""

# Both exports have an instruction listing and a digest of the target. Exact
# field sets keep entries with additional source or build evidence in the scan.
_DISASSEMBLY_FIELDS = (
    frozenset({"start", "end", "fileOffset", "bytes", "sha256", "instructions",
               "ripReferences", "gnuBytePartitionEqual"}),
    frozenset({"start", "end", "fde", "fileOffset", "size", "sha256",
               "instructionCount", "instructions"}),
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

        def same_window(candidate):
            # Some records store only the fields changed during linking, so
            # an absent identity field inherits the registered window's
            # value (the rule peer_comparisons.same_source applies); an
            # explicit field that differs names another FDE.
            return all(candidate.get(key, w[key]) == w[key]
                       for key in ('id', 'start', 'end', 'target_body_sha256'))

        # A linked body can replace an earlier partial placement with its
        # own archived input. Only follow the same registered FDE, at
        # every link of the chain including the final archived input: a
        # prior candidate for a different window must not register its
        # path as this window's own placement.
        while prior.get('prior_candidate') and same_window(prior):
            sources.append((prior['evidence'], prior['source']['body_sha256']))
            prior = prior['prior_candidate']
        if same_window(prior):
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
