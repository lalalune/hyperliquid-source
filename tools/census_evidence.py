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


class IndexedSourceEvidence:
    """Authenticate a repeat observation of an owned, unlinked compiler body.

    RE-002 #3929: the dep-wave1 and Serde-content censuses cannot otherwise
    verify their registrations while the older RE-005/RE-010 comparisons are
    present. These two reports index the same RE-010 compiler archive; they
    do not claim another target interval. Any failed check leaves it occupied.
    """
    TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    ARCHIVE = 'research/work-items/RE-010-alt-action-deserializers/bodies.bin'
    REPORTS = {
        'research/work-items/RE-010-alt-action-deserializers/comparison.json':
            'fb2e9e353ca9e796c3b5c3624675a363b674c21d04794a97251f3af9d4ea8337',
        'research/work-items/RE-005-node115-reuse-callee-audit/first-decoder-record.json':
            '30b445bf23d8cb93bae9291111affe0a0fc19bf28b2af3e3defd7e5d142e94ba',
        'research/work-items/RE-002-node115-elf-rmp-action-readers/records.json':
            '8b18e42739fe05c54dfa9e4dffaea4fd036d1c5236f135d529a690c0db7e8e80',
        'research/work-items/RE-002-node115-elf-rmp-message-readers/records.json':
            'a963043e700098ce2042279d9c52c35f85b72e8bac4a0fa9cea00a6baa5a0e4a',
        'research/work-items/RE-002-node115-elf-rmp-struct-readers/records.json':
            'aef5a51ead7ececa8f5714095dba0f250adc763e29a3582fd79e30cf691fb807',
    }
    ARCHIVE_PREFIX = 1452405
    ARCHIVE_PREFIX_SHA256 = '29adbdb9d0015a0ce9248fa7f0fb4a693ef7878b96731f123d6e09381897a2b4'

    def __init__(self, root, registry, packet, prefix):
        from elf_index import sections

        self.root = root
        self.registry = registry
        self.packet = packet
        self.prefix = prefix
        self.checked = set()
        self.cache = {}
        self.parsed_cache = {}
        self.originals = None
        data = (root / 'artifacts/node/115/hl-node').read_bytes()
        if self.sha(data) != self.TARGET:
            raise ValueError('wrong node #115 target')
        text = next(s for s in sections(data) if s['name'] == '.text')
        self.target, self.text = data, text

    @staticmethod
    def sha(data):
        from hashlib import sha256
        return sha256(data).hexdigest()

    def pinned(self, relative):
        if relative not in self.cache:
            path = (self.root / relative).resolve()
            if not path.is_relative_to(self.root):
                raise ValueError('evidence path escapes repository')
            raw = path.read_bytes()
            if self.sha(raw) != self.registry.get('evidence_sha256', {}).get(relative):
                raise ValueError('unpinned or changed evidence')
            self.cache[relative] = raw
        return self.cache[relative]

    def record(self, ref):
        row = self.parsed(ref['path'])
        for index in ref['pointer']:
            row = row[index]
        return row

    def parsed(self, relative):
        import json
        if relative not in self.parsed_cache:
            self.parsed_cache[relative] = json.loads(self.pinned(relative))
        return self.parsed_cache[relative]

    def load_originals(self):
        import json
        relative = self.packet.relative_to(self.root).as_posix()
        doc = json.loads(self.pinned(relative + '/census.json'))
        if doc['target_sha256'] != self.TARGET or doc['window_prefix'] != self.prefix:
            raise ValueError('wrong original census')
        rows = doc.get('records', doc.get('windows'))
        self.original_bodies = self.pinned(relative + '/bodies.bin')
        self.originals = {(r['start'], r['end']): r for r in rows}

    def owns_original(self, owner, original):
        """Follow only same-function replacements to the original body."""
        keys = ('id', 'start', 'end', 'target_body_sha256')
        expected = tuple(original[k] for k in keys)
        seen = set()
        while True:
            # Shorthand priors inherit function identity, never source bytes.
            # An explicitly different identity always breaks the chain.
            identity = tuple(owner.get(k, expected[i]) for i, k in enumerate(keys))
            ref = owner.get('source', {})
            version = (ref.get('path'), ref.get('offset'), ref.get('body_sha256'),
                       owner.get('evidence'))
            if identity != expected or (identity, version) in seen:
                return False
            seen.add((identity, version))
            n = original['end'] - original['start']
            off = ref.get('offset')
            if (type(off) is int and off >= 0 and ref.get('encoding') == 'binary'
                    and ref.get('length', n) == n
                    and self.sha(self.pinned(ref['path'])[off:off + n]) == original['source_body_sha256']
                    and ref.get('body_sha256') == original['source_body_sha256']):
                return True
            prior = owner.get('prior_candidate')
            if not isinstance(prior, dict):
                return False
            owner = self.record(prior) if 'path' in prior else prior

    def original_match(self, row, owner):
        """Recover the original compiler input and exact target body."""
        from byte_progress import compare
        if self.originals is None:
            self.load_originals()
        original = self.originals.get((row['start'], row['end']))
        if original is None or not self.owns_original(owner, original):
            return None
        start, end = row['start'], row['end']
        n = end - start
        off = original['source_offset'] if 'source_offset' in original else original['source_body_offset']
        body = self.original_bodies[off:off + n]
        fields = [dict(offset=f['offset'], width=4,
                       kind=f.get('type', f.get('kind')), addend=f['addend'])
                  for f in original['relocations']]
        target_off = self.text['offset'] + start - self.text['address']
        target = self.target[target_off:target_off + n]
        if (len(body) != n or self.sha(body) != original['source_body_sha256']
                or self.sha(target) != original['target_body_sha256']
                or original['source_body_len'] != n
                or not compare(body, target, original['relocations'])['relocation_qualified']):
            return None
        return original, body, target, fields

    def reader_fields(self, model, row, target, fields):
        """Check reader operands, including tables in the target's .rodata.

        Reader annotations use the linked PC32 addend -4. The compiler input
        may instead carry its section-relative table addend. Only a validated
        switch table can bridge that notation difference; all other canonical
        relocation fields must remain exactly equal.
        """
        from elf_index import sections
        from struct import unpack, unpack_from
        observed_fields = model['fields']
        if type(observed_fields) is not list or len(observed_fields) != len(fields):
            return False
        normalized = []
        for field, expected in zip(observed_fields, fields):
            observed = dict(offset=field['offset'], width=4,
                            kind=field['kind'], addend=field['addend'])
            if 'table' in field:
                table = field['table']
                if (observed['kind'] != 2 or observed['addend'] != -4
                        or type(table) is not list or not table
                        or len(table) > len(target) // 4
                        or any(type(dest) is not int for dest in table)):
                    return False
                if observed != dict(expected, addend=-4):
                    return False
                displacement, = unpack_from('<i', target, observed['offset'])
                address = row['start'] + observed['offset'] + displacement + 4
                size = 4 * len(table)
                section = next((s for s in sections(self.target)
                                if s['name'] == '.rodata' and s['address'] <= address
                                and address + size <= s['address'] + s['size']), None)
                if section is None:
                    return False
                offset = section['offset'] + address - section['address']
                words = unpack('<' + 'i' * len(table), self.target[offset:offset + size])
                if [address + word - row['start'] for word in words] != table:
                    return False
            normalized.append(dict(observed, addend=expected['addend']) if 'table' in field else observed)
        return normalized == fields

    def repeat(self, path, doc, row, owner):
        """Return true only for byte-identical source and relocation evidence."""
        try:
            indexed = set(row) == {'basis', 'end', 'source', 'start'}
            reader = set(row) == {'end', 'model', 'outside', 'own', 'raw_equal', 'sha256', 'start'}
            basis = row.get('basis')
            # Integer bases identify another row in the same pinned report.
            numeric_basis = (indexed and type(basis) is int and any(
                type(r) is dict and r.get('start') == basis for r in doc['records']))
            if (owner is None or path.parent == self.packet or not (indexed or reader)
                    or (indexed and ((basis not in ('code', 'literals') and not numeric_basis)
                                     or type(row['source']) is not int)) or 'id' in row):
                return False
            relative = path.relative_to(self.root).as_posix()
            expected = self.REPORTS[relative]
            if doc.get('target_sha256') != self.TARGET:
                return False
            if path not in self.checked:
                if (self.sha(path.read_bytes()) != expected
                        or self.registry.get('evidence_sha256', {}).get(relative, expected) != expected):
                    return False
                self.checked.add(path)
            match = self.original_match(row, owner)
            if match is None:
                return False
            original, body, target, fields = match
            if reader:
                model = doc['models'][row['model']]
                return (bytes.fromhex(model['body']) == body
                        and self.reader_fields(model, row, target, fields)
                        and row['sha256'] == self.sha(target)
                        and row['raw_equal'] == sum(a == b for a, b in zip(body, target))
                        and row['outside'] == len(target) - 4 * len(fields))
            source = doc['sources'][row['source']]
            archive = self.pinned(self.ARCHIVE)
            if relative.endswith('/first-decoder-record.json'):
                archive = archive[:self.ARCHIVE_PREFIX]
                if self.sha(archive) != self.ARCHIVE_PREFIX_SHA256:
                    return False
            source_off = source['source_offset']
            return (type(source_off) is int and source_off >= 0
                    and archive[source_off:source_off + len(body)] == body
                    and source['source_body_sha256'] == self.sha(body)
                    and source['relocations'] == fields)
        except (KeyError, IndexError, OSError, TypeError, ValueError):
            return False


class LinkedSourceEvidence(IndexedSourceEvidence):
    """Recognize the five authenticated h2/tokio placement revisions."""
    REPORTS = dict(IndexedSourceEvidence.REPORTS, **{
        'research/work-items/RE-002-node115-tokio-h2-task-handles-link/linked-comparison.json':
            'b43a2fdbc7dd7d9af8f7ed89ab4480ca7981933d10720eb4e5df380d3a4bc73c',
        'research/work-items/RE-002-node115-tokio-h2-task-polls-link/linked-comparison.json':
            '1797c50071d789aeedd4edc83e9e4b7685dbc0e4c11f1cb3a9149066e3f58da2',
        'research/work-items/RE-002-node115-tokio-h2-vectored-write-link/linked-comparison.json':
            '459db0c5c21dde5217c163c05b0a86a200336129f7a2fa6866a761f8b1ea2e4d',
        'research/work-items/RE-002-node115-tokio-h2-block-on-link/linked-comparison.json':
            '432fbed01148b92f6883a941125e41786b6ab060b2968549c40ab2d91f9c95b2',
        'research/work-items/RE-002-node115-tokio-h2-dealloc-link/linked-comparison.json':
            '3c95e3f0585ba96c163970fb0d4aac7b2518edc5e861622daec04a79648f5bcb',
    })

    def linked(self, path, doc, row, owner):
        try:
            if owner is None or path.parent == self.packet:
                return False
            relative = path.relative_to(self.root).as_posix()
            expected = self.REPORTS[relative]
            if (relative not in self.LINKED or doc.get('target_sha256') != self.TARGET
                    or self.sha(path.read_bytes()) != expected
                    or self.registry.get('evidence_sha256', {}).get(relative, expected) != expected):
                return False
            match = self.original_match(row, owner)
            if match is None:
                return False
            original, body, target, fields = match
            if (row['id'] != owner['id'] or row['length'] != len(body)
                    or row['sha256'] != self.sha(target)
                    or row['prior_sha256'] != original['source_body_sha256']
                    or row['unlinked_sha256'] != original['source_body_sha256']):
                return False
            for build in row['builds']:
                ref = build['source']
                off = ref['offset']
                if (ref['path'] != owner['source']['path'] or ref['body_sha256'] != self.sha(body)
                        or self.pinned(ref['path'])[off:off + len(body)] != body
                        or [dict(offset=f[0], width=4, kind=f[1], addend=f[4])
                            for f in build['fields']] != fields):
                    continue
                link = build['relocations']
                if link['path'] == owner['evidence'] and self.record(link) == original['relocations']:
                    return True
            return False
        except (KeyError, IndexError, OSError, TypeError, ValueError):
            return False

    def evm_repeat(self, path, doc, row, owner):
        """Recognize the one EVM report of an already pinned HTTP FDE."""
        from byte_progress import compare
        relative = 'research/work-items/RE-011-node115-evm-rpc-identity-batch-8/records.json'
        expected = '36ca05fcffc29d02714712689b2a5d2558424fa0062bdfca96c86d34a540c167'
        keys = {'call_sites', 'comparison', 'dependency', 'end', 'fde', 'label',
                'name', 'references', 'relocations', 'source_body_sha256',
                'source_offset', 'start', 'target_body_sha256'}
        try:
            if (owner is None or path.parent == self.packet
                    or path.relative_to(self.root).as_posix() != relative
                    or doc.get('target_sha256') != self.TARGET
                    or self.sha(path.read_bytes()) != expected
                    or self.registry.get('evidence_sha256', {}).get(relative) != expected
                    or set(row) != keys or row['start'] != 0x2d10d80
                    or owner['id'] != self.prefix + '2d10d80'):
                return False
            match = self.original_match(row, owner)
            if match is None:
                return False
            original, body, target, fields = match
            row_fields = [dict(offset=f['offset'], width=4,
                               kind=f.get('type', f.get('kind')), addend=f['addend'])
                          for f in row['relocations']]
            off = row['source_offset']
            source = self.pinned(relative.rsplit('/', 1)[0] + '/bodies.bin')
            return (row['dependency'] == original['dependency'] == owner['dependency']
                    and row['source_body_sha256'] == original['source_body_sha256']
                    and row['target_body_sha256'] == self.sha(target)
                    and type(off) is int and off >= 0
                    and source[off:off + len(body)] == body
                    and row_fields == fields
                    and row['comparison'] == compare(body, target, original['relocations'])
                    and row['fde']['start'] == row['start']
                    and row['fde']['end'] == row['end'])
        except (KeyError, IndexError, OSError, TypeError, ValueError):
            return False

    LINKED = {
        'research/work-items/RE-002-node115-tokio-h2-task-handles-link/linked-comparison.json',
        'research/work-items/RE-002-node115-tokio-h2-task-polls-link/linked-comparison.json',
        'research/work-items/RE-002-node115-tokio-h2-vectored-write-link/linked-comparison.json',
        'research/work-items/RE-002-node115-tokio-h2-block-on-link/linked-comparison.json',
        'research/work-items/RE-002-node115-tokio-h2-dealloc-link/linked-comparison.json',
    }
