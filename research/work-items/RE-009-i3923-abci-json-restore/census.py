"""Register exactly two complete state-reader intervals."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-json-restore-'


def build_delta(records, bodies_sha, census_sha):
    code, evidence = D+'/bodies.bin', D+'/census.json'
    expected = [(0x3ef18b0,368,10,'serde_json::de::from_trait for the state reader'),
                (0x404c260,2242,77,'AbciStateDe JSON visitor in deserialize_struct')]
    windows = []
    offset = 0
    for i, (row, (start, size, slots, label)) in enumerate(zip(records, expected, strict=True)):
        if ((row['start'], row['end'], row['source_offset']) != (start, start+size, offset)
                or not row['comparison']['relocation_qualified']
                or len(row['relocations']) != slots):
            raise ValueError('state reader extent or relocations')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start,'x'), component='abci', target='node115',
            label=f'{label} ({start:#x})',
            start=start, end=start+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Serde derive with serde_json 1.0.154 and boxed Exchange layout probe',
            boundary_basis='Whole .text FDE vs STT_FUNC, caller, CFI and LSDA checked',
            source=dict(path=code,encoding='binary',offset=offset,length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))
        if i==0:
            windows[-1]['dependency'] = 'vendored-crates'
        offset += size
    return dict(windows=windows,evidence_sha256={code:bodies_sha,evidence:census_sha})
