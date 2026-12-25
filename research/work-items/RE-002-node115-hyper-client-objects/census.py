"""Registry rows for the extents in census.json (tools/register_census_delta.py contract)."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAME = HERE.name
D = f'research/work-items/{NAME}/'
WINDOW_PREFIX = NAME.split('-', 2)[2] + '-'


def build_delta(records, bodies_sha, census_sha):
    windows = []
    for i, r in enumerate(records):
        n = r['end'] - r['start']
        if r['unwind'] not in ('equal', 'padding') or r['fixed_bytes'] < 1:
            raise ValueError(f'{r["start"]:#x} unwind record')
        odd = sum(o['equal'] is False for o in r['operands'])
        note = f'; {odd} of {len(r["operands"])} operand referents unequal' if odd else ''
        windows.append(dict(
            id=f'{WINDOW_PREFIX}{r["start"]:x}', component='foundation', target='node115',
            dependency='rust-core' if r['symbol'].startswith('_ZN4core3ptr') else 'vendored-crates',
            start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
            label=f'{r["label"]} ({r["start"]:#x}){note}',
            boundary_basis='Complete #115 FDE, object STT_FUNC and unwind record',
            source_kind=f'Rust 1.95.0 ThinLTO rebuild of locked crates, probe {r["build"]}',
            source=dict(path=D + 'bodies.bin', encoding='binary', offset=r['source_offset'], length=n,
                        body_sha256=r['source_body_sha256']),
            evidence=D + 'census.json',
            relocations=dict(path=D + 'census.json', pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={D + 'bodies.bin': bodies_sha, D + 'census.json': census_sha})
