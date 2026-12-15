"""Identify packet records that describe only disassembly of the target ELF."""

from pathlib import Path

# Both exports have an instruction listing and a digest of the target. Exact
# field sets keep entries with additional source or build evidence in the scan.
_DISASSEMBLY_FIELDS = (
    frozenset({"start", "end", "fileOffset", "bytes", "sha256", "instructions",
               "ripReferences", "gnuBytePartitionEqual"}),
    frozenset({"start", "end", "fde", "fileOffset", "size", "sha256",
               "instructionCount", "instructions"}),
)


def is_target_disassembly(record):
    # Packet rows come from JSON lists; a non-object row is not a
    # disassembly record, not a reason to crash the scan.
    return type(record) is dict and record.keys() in _DISASSEMBLY_FIELDS


def own_placements(root, registry, prefix):
    """Recognize pinned placements and archived inputs for this census only."""
    from hashlib import sha256

    if type(prefix) is not str:
        raise ValueError("census prefix must be a string")
    root = Path(root)
    root_resolved = root.resolve()
    result = set()
    checked = {}
    for w in registry['windows']:
        if type(w) is not dict:
            raise ValueError("registry window must be an object")
        prior = w.get('prior_candidate')
        if not prior:
            continue
        if type(w.get('id')) is not str:
            raise ValueError("registry window id must be a string")
        if not w['id'].startswith(prefix):
            continue
        if type(prior) is not dict:
            raise ValueError("prior_candidate must be an object")
        sources = [(w['evidence'], w['source']['body_sha256'])]
        # A linked body can replace an earlier partial placement with its
        # own archived input. Only follow the same registered FDE.
        while prior.get('prior_candidate') and all(
            prior.get(key) == w[key] for key in ('id', 'start', 'end', 'target_body_sha256')
        ):
            sources.append((prior['evidence'], prior['source']['body_sha256']))
            prior = prior['prior_candidate']
            if type(prior) is not dict:
                raise ValueError("prior_candidate must be an object")
        sources.append((prior.get('path'), w['target_body_sha256']))
        for path, digest in sources:
            if not path:
                continue
            if type(path) is not str:
                raise ValueError("evidence path must be a string")
            file = root / path
            # Evidence is pinned inside the repository: an absolute or
            # parent-escaping registry path must not let a file outside
            # the root authenticate a placement.
            if not file.resolve().is_relative_to(root_resolved):
                raise ValueError(f"evidence path escapes root: {path!r}")
            if path not in checked:
                try:
                    data = file.read_bytes()
                except OSError:
                    # Missing or non-file evidence cannot verify a
                    # placement; leave it unrecognized instead of
                    # crashing the census.
                    checked[path] = False
                else:
                    checked[path] = sha256(data).hexdigest() == registry['evidence_sha256'].get(path)
            if checked[path]:
                result.add((file, w['id'], w['start'], w['end'], digest))
    return result
