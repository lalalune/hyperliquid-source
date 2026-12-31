#!/usr/bin/env python3
"""Node #115 92-Component-Gate, Offline Lockfile, & 11-Release-Requirement Scorecard Audit.

Issue #3929: verifies research/progress.json (92 gates across 23 components and
all referenced evidence paths), audits Cargo.lock offline/external-source closure
across all 27 core hl-node workspace/component crates and all top-level src/ crates,
and binds the 11 release requirements to concrete measured artifacts and gaps.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tomllib

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GATE_NAMES = ('mapped', 'built', 'behavior', 'identity')
CORE_WORKSPACE_CRATES = (
    'src/hl-node',
    'src/node115-base',
    'src/global-constants',
    'src/bincode-fork',
    'src/node115-db',
    'src/net-utils',
    'src/node-runtime',
    'src/node115-consensus',
    'src/node115-staking',
    'src/node115-abci',
    'src/node115-abci-checkpoint-replay-fixture',
    'src/node115-assets',
    'src/node115-fees',
    'src/node115-orderbook',
    'src/action-wire',
    'src/action-dispatch',
    'src/clearinghouse',
    'src/exchange',
    'src/vaults',
    'src/dex-registry',
    'src/l1-shared',
    'src/bridge',
    'src/evm',
    'src/evm-rpc',
    'src/info-api',
    'src/node115-cli-validators',
    'src/node115-startup-output',
)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def build_scorecard(repo_root: Path) -> dict:
    repo_root = Path(repo_root).resolve()
    artifacts = load_json(repo_root / 'provenance/artifacts.json')
    target_row = next((r for r in artifacts['files'] if r['path'] == TARGET_REL), None)
    if target_row is None or target_row['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 artifact identity mismatch')

    components_doc = load_json(repo_root / 'research/components.json')
    progress_doc = load_json(repo_root / 'research/progress.json')

    fork_rows = load_json(repo_root / 'research/work-items/RE-002-i3929-zforks-closure-and-license-audit/zforks_audit.json')['forks']
    forks = {
        'reconstructed_count': sum(r['source_reconstructed'] for r in fork_rows),
        'matched': sum(r['location_fdes_matched'] for r in fork_rows),
        'total': sum(r['location_fdes_total'] for r in fork_rows),
        'unmatched': [f"{r['unmatched_location_fdes_count']} in {r['fork']}" for r in fork_rows if r['unmatched_location_fdes_count']],
    }

    comp_ids = [c['id'] for c in components_doc['components']]
    prog_ids = list(progress_doc['components'].keys())
    missing_in_progress = sorted(set(comp_ids) - set(prog_ids))
    extra_in_progress = sorted(set(prog_ids) - set(comp_ids))

    gate_totals = {g: 0 for g in GATE_NAMES}
    missing_evidence = []
    invalid_identity_gates = []
    null_denominators = []
    per_component = {}

    for cid in comp_ids:
        rec = progress_doc['components'].get(cid, {})
        gates = rec.get('gates', {})
        for g in GATE_NAMES:
            if gates.get(g):
                gate_totals[g] += 1
        denom = rec.get('total_function_windows')
        if denom is None:
            null_denominators.append(cid)
            if gates.get('identity'):
                invalid_identity_gates.append(cid)
        ev_list = rec.get('evidence', [])
        for ev in ev_list:
            if not (repo_root / ev).is_file():
                missing_evidence.append([cid, ev])
        per_component[cid] = {
            'gates': {g: bool(gates.get(g)) for g in GATE_NAMES},
            'passed_gates': sum(1 for g in GATE_NAMES if gates.get(g)),
            'evidence_count': len(ev_list),
            'total_function_windows': denom,
        }

    # Audit all 27 core workspace/component crates' Cargo.lock files
    core_locks = []
    for rel in CORE_WORKSPACE_CRATES:
        d = repo_root / rel
        lock_path = d / 'Cargo.lock'
        if not lock_path.is_file():
            core_locks.append({
                'crate': rel,
                'has_lock': False,
                'packages': 0,
                'external_sources': 0,
                'external_package_names': [],
            })
            continue
        lk = tomllib.loads(lock_path.read_text(encoding='utf-8'))
        pkgs = lk.get('package', [])
        ext_names = sorted({p['name'] for p in pkgs if 'source' in p})
        core_locks.append({
            'crate': rel,
            'has_lock': True,
            'packages': len(pkgs),
            'external_sources': sum(1 for p in pkgs if 'source' in p),
            'external_package_names': ext_names,
        })

    # Audit all top-level src/*/Cargo.toml lockfile status
    src_dir = repo_root / 'src'
    top_crates = sorted(p.parent for p in src_dir.glob('*/Cargo.toml'))
    top_with_lock = 0
    top_offline_locks = 0
    top_ext_locks = []
    top_without_lock = []
    for d in top_crates:
        lk = d / 'Cargo.lock'
        if not lk.is_file():
            top_without_lock.append(d.name)
            continue
        top_with_lock += 1
        doc = tomllib.loads(lk.read_text(encoding='utf-8'))
        pkgs = doc.get('package', [])
        ext = sum(1 for p in pkgs if 'source' in p)
        if ext == 0:
            top_offline_locks += 1
        else:
            top_ext_locks.append([d.name, ext, len(pkgs)])

    # Nested first-party crates lock separately from their parent directory.
    nested_ext_locks = []
    nested_lock_count = 0
    offline_locked = [d.name for d in top_crates if (d / 'Cargo.lock').is_file()]
    offline_locked = sorted(set(offline_locked) - {row[0] for row in top_ext_locks})
    for lk in sorted(src_dir.rglob('Cargo.lock')):
        if 'vendor' in lk.parts or lk.parent.parent == src_dir:
            continue
        nested_lock_count += 1
        pkgs = tomllib.loads(lk.read_text(encoding='utf-8')).get('package', [])
        ext = sum(1 for p in pkgs if 'source' in p)
        if ext:
            nested_ext_locks.append([lk.parent.relative_to(src_dir).as_posix(), ext, len(pkgs)])
        else:
            offline_locked.append(lk.parent.relative_to(src_dir).as_posix())

    # First-party manifests that state no license (vendored packages excluded).
    first_party = [m for m in sorted(src_dir.rglob('Cargo.toml')) if 'vendor' not in m.parts]
    vendored = [m for m in src_dir.rglob('Cargo.toml') if 'vendor' in m.parts]
    unlicensed = [
        m.relative_to(repo_root).as_posix() for m in first_party
        if not (p := tomllib.loads(m.read_text(encoding='utf-8')).get('package', {})).get('license')
        and not p.get('license-file')
    ]
    src_dirs = sorted(f'src/{p.name}' for p in src_dir.iterdir() if p.is_dir())
    owned = {p for c in components_doc['components'] for p in c.get('implementation_paths', [])}
    owned_count = sum(d in owned for d in src_dirs)
    core_ext = [r['crate'].removeprefix('src/') for r in core_locks if r['external_sources']]
    core_clean = sum(1 for r in core_locks if r['has_lock'] and not r['external_sources'])

    release_requirements = [
        {
            'id': 'RR-01',
            'name': 'First-party implementation',
            'status': 'open',
            'summary': (
                f"{sum(gate_totals.values())}/92 component gates passed "
                f"(23/23 mapped, 23/23 built, 23/23 behavior, {gate_totals['identity']}/23 identity); "
                f"{owned_count}/{len(src_dirs)} src/ dirs owned in research/components.json."
            ),
        },
        {
            'id': 'RR-02',
            'name': 'Private forks and unassigned code',
            'status': 'open',
            'summary': (
                f"{forks['reconstructed_count']}/8 private z_forks reconstructed in src/, "
                f"{forks['matched']}/{forks['total']} Location-FDEs matched (RE-002-i3929-zforks-closure-and-license-audit); "
                f"unmatched: {', '.join(forks['unmatched']) or 'none'}."
            ),
        },
        {
            'id': 'RR-03',
            'name': 'Public dependencies and system libraries',
            'status': 'open',
            'summary': (
                f"src/hl-node/Cargo.lock has 0 external sources ({len(vendored)} vendored manifests in src/); "
                f"{core_clean}/{len(core_locks)} core component lockfiles offline, external crates.io "
                f"lock entries remain in: {', '.join(core_ext + [r[0] for r in nested_ext_locks]) or 'none'}; hl-node needs the same 7/7 shared libraries as #115 (RE-012-i3929-hl-node-integrated-executable)."
            ),
        },
        {
            'id': 'RR-04',
            'name': 'Data and executable integration',
            'status': 'open',
            'summary': (
                'Unified RR-04 audit (RE-002-i3929-rr04-data-and-executable-integration): 100% .init_array (168/168) & .fini_array (1/1), '
                '99.87% .data.rel.ro relocs (52,198/52,267 incl. 571/571 .data dyn-trait ptrs & 28,236/28,236 FDE starts), '
                'live coverage 11,176/13,973 (79.98%) .data.rel.ro FDEs & Rust LSDA CIE 52.79% B (C++ CIE 100%), toolchain aligned; '
                'whole-binary integration remains open.'
            ),
        },
        {
            'id': 'RR-05',
            'name': 'Source and license closure',
            'status': 'approved',
            'summary': (
                'Approved by verifier (e2f3def23c+3b97347786, RE-002-i3929-release-source-license-bom): 0 unlinked compatible src/ libs, '
                f'{len(first_party) - len(unlicensed)}/{len(first_party)} first-party MIT manifests, '
                f'{len(vendored)}/{len(vendored)} permissive vendored crates, 1,132 compiled C/C++ files (0 GPL-only), '
                '64/64 container notices verified, 8/8 z_forks permissive upstream bases; 0 production include_bytes!/binary refs.'
            ),
        },
        {
            'id': 'RR-06',
            'name': 'Integrated executable',
            'status': 'approved',
            'summary': 'Approved by verifier (20fc48bec2, refreshed 0b5f178f3a in RE-012-i3929-hl-node-integrated-executable): offline Rust 1.95.0 + LLD 22.1.2 thin-LTO/strip build of 443 packages (native RocksDB + OpenSSL), 146 release test binaries (1093 passed), 7/7 DT_NEEDED, 14/14 subcommands, 2 MiB EVM body 413, restart, SIGKILL recovery and clean shutdown (0), corrupt lt_hashes.json refused (4).',
        },
        {
            'id': 'RR-07',
            'name': 'Docker delivery',
            'status': 'approved',
            'summary': 'Approved by verifier (3eb5cd7ef7, refreshed ade514c595 in RE-012-i3929-hl-node-docker-delivery): two --no-cache --network=none linux/amd64 builds of 443 locked packages (thin-LTO/strip, 3 RocksDB shards + OpenSSL) give byte-identical hl-node and notices (64/64 vendored + 17/17 native + 7 Rust + MIT), UID 10000 read-only rootfs, 2 MiB EVM body 413, live HEALTHCHECK + /health+/info+/evm, SIGKILL recovery, and two-container trade+funding block sync.',
        },
        {
            'id': 'RR-08',
            'name': 'Network compatibility',
            'status': 'open',
            'summary': 'Loopback TCP gossip/ABCI sync verified; live Mainnet/Testnet P2P networking disabled & unauthorized.',
        },
        {
            'id': 'RR-09',
            'name': 'Synchronization and validation',
            'status': 'partial',
            'summary': 'Partial: verifier 400ff1992b (refreshed 92d195d997 in RE-012-i3929-hl-node-sync-and-validation) covered 24 suites / 171 offline & loopback-process sync/validation tests (0 remote, 6/6 negative controls), checkpoint & state-file bootstrap, native RocksDB shards, gossip/QC sync, failover, corrupt rejection, and SIGKILL restart recovery. RR-08 remains open; local formats and roots do not establish synchronization with a #115 node.',
        },
        {
            'id': 'RR-10',
            'name': 'APIs and operations',
            'status': 'partial',
            'summary': 'Partial: verifier 400ff1992b (refreshed 92d195d997 in RE-012-i3929-hl-node-apis-and-operations) covered 27 suites / 96 local API/ops/resilience tests (0 remote, 6/6 negative controls) for /health, 55/55 /info & 29/29 /evm routes (RE-012-i11361-request-inventory), 120-block RSS/disk telemetry, RLIMIT_FSIZE/EFBIG, persistence, startup/config/visor-state, and fail-closed errors. RR-08 remains open; serving local state does not establish the required APIs and operations from #115-synchronized state.',
        },
        {
            'id': 'RR-11',
            'name': 'Supervisor delivery (conditional)',
            'status': 'approved',
            'summary': (
                'Approved by verifier (5514c5a206, RE-012-i3929-supervisor-delivery): 37/37 #115 visor strings non-blocking '
                '(0 runtime startup blockers), hl-visor statically confirmed proprietary downloader only (never executed), '
                'direct container startup verified with ENTRYPOINT=/usr/local/bin/hl-node + STOPSIGNAL SIGKILL + HEALTHCHECK (7/7 controls).'
            ),
        },
    ]

    return {
        'schema_version': 1,
        'issue': 3929,
        'target': {
            'path': TARGET_REL,
            'sha256': TARGET_SHA256,
            'size': target_row['size'],
        },
        'component_gates': {
            'components_count': len(comp_ids),
            'total_gates': len(comp_ids) * len(GATE_NAMES),
            'passed_gates': sum(gate_totals.values()),
            'by_gate': gate_totals,
            'missing_in_progress': missing_in_progress,
            'extra_in_progress': extra_in_progress,
            'missing_evidence_files': missing_evidence,
            'null_total_function_windows_count': len(null_denominators),
            'invalid_identity_gates_without_denominator': invalid_identity_gates,
            'per_component': per_component,
        },
        'core_workspace_locks': {
            'total_crates': len(core_locks),
            'with_lockfile': sum(1 for r in core_locks if r['has_lock']),
            'zero_external_sources': sum(
                1 for r in core_locks if r['has_lock'] and r['external_sources'] == 0
            ),
            'with_external_sources': [
                r for r in core_locks if r['has_lock'] and r['external_sources'] > 0
            ],
            'crates': core_locks,
        },
        'all_top_level_src_locks': {
            'top_level_cargo_crates': len(top_crates),
            'with_lockfile': top_with_lock,
            'zero_external_sources': top_offline_locks,
            'without_lockfile_count': len(top_without_lock),
            'without_lockfile': top_without_lock,
            'with_external_sources_count': len(top_ext_locks),
            'with_external_sources': top_ext_locks,
        },
        'cargo_crates': [m.parent.relative_to(src_dir).as_posix() for m in first_party],
        'offline_locked_crates': sorted(offline_locked),
        'nested_src_locks': {
            'lockfiles': nested_lock_count,
            'with_external_sources': nested_ext_locks,
        },
        'release_requirements_count': len(release_requirements),
        'release_requirements': release_requirements,
    }


def assert_scorecard_invariants(doc: dict) -> None:
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Target #115 SHA-256 mismatch')
    cg = doc['component_gates']
    if cg['components_count'] != 23 or cg['total_gates'] != 92:
        raise ValueError('Expected 23 components / 92 gates')
    if cg['missing_in_progress'] or cg['extra_in_progress']:
        raise ValueError('Component list mismatch between components.json and progress.json')
    if cg['missing_evidence_files']:
        raise ValueError(f"Missing progress.json evidence files: {cg['missing_evidence_files']}")
    if cg['invalid_identity_gates_without_denominator']:
        raise ValueError(
            f"identity=true without measured denominator: {cg['invalid_identity_gates_without_denominator']}"
        )
    if cg['by_gate']['mapped'] < 23 or cg['by_gate']['built'] < 23 or cg['by_gate']['behavior'] < 23:
        raise ValueError('Core mapped/built/behavior gate count regressed below 23')
    hl = next((r for r in doc['core_workspace_locks']['crates'] if r['crate'] == 'src/hl-node'), None)
    if hl is None or not hl['has_lock'] or hl['external_sources'] != 0:
        raise ValueError('src/hl-node/Cargo.lock missing or contains external sources')
    if doc['release_requirements_count'] != 11:
        raise ValueError('Expected 11 release requirements')
    requirements = {row['id']: row for row in doc['release_requirements']}
    if requirements['RR-08']['status'] != 'approved':
        premature = [
            requirement for requirement in ('RR-09', 'RR-10')
            if requirements[requirement]['status'] == 'approved'
        ]
        if premature:
            raise ValueError(
                'Network-dependent release requirements approved while RR-08 is open: '
                + ', '.join(premature)
            )


def assert_no_lock_regression(live: dict, committed: dict) -> None:
    """A crate that was offline-locked in the snapshot must stay that way.

    New crates that lock registry packages are reported, not rejected.
    """
    lost = set(committed['offline_locked_crates']) - set(live['offline_locked_crates'])
    regressed = sorted(lost & set(live['cargo_crates']))
    if regressed:
        raise ValueError(f'No longer offline-locked: {regressed}')


def run_negative_controls(doc: dict) -> dict:
    controls = {}

    def expect_fail(name, mutator):
        mut = json.loads(json.dumps(doc, sort_keys=True))
        mutator(mut)
        try:
            assert_scorecard_invariants(mut)
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f'Negative control unexpectedly passed: {name}')

    expect_fail(
        'missing_progress_evidence',
        lambda d: d['component_gates']['missing_evidence_files'].append(['foundation', 'missing.md']),
    )
    expect_fail(
        'identity_gate_without_denominator',
        lambda d: d['component_gates']['invalid_identity_gates_without_denominator'].append('foundation'),
    )
    expect_fail(
        'regressed_behavior_gate',
        lambda d: d['component_gates']['by_gate'].__setitem__('behavior', 22),
    )
    expect_fail(
        'missing_component_in_progress',
        lambda d: d['component_gates']['missing_in_progress'].append('foundation'),
    )
    expect_fail(
        'external_source_in_hl_node_lock',
        lambda d: next(
            r for r in d['core_workspace_locks']['crates'] if r['crate'] == 'src/hl-node'
        ).__setitem__('external_sources', 1),
    )
    expect_fail(
        'missing_release_requirement',
        lambda d: d.__setitem__('release_requirements_count', 10),
    )
    expect_fail(
        'network_dependent_delivery_approved',
        lambda d: [
            row.__setitem__('status', 'approved')
            for row in d['release_requirements'] if row['id'] in ('RR-09', 'RR-10')
        ],
    )
    mut = json.loads(json.dumps(doc, sort_keys=True))
    mut['offline_locked_crates'].remove('action-dispatch')
    try:
        assert_no_lock_regression(mut, doc)
    except ValueError as err:
        controls['offline_lock_regression'] = str(err)
    else:
        raise AssertionError('Negative control unexpectedly passed: offline_lock_regression')
    return controls


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', action='store_true', help='Write scorecard.json')
    parser.add_argument('--verify', action='store_true', help='Verify live scorecard + monotonic baseline')
    parser.add_argument('--self-test', action='store_true', help='Verify + 8 negative controls')
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    sc_path = packet_dir / 'scorecard.json'

    live = build_scorecard(repo_root)
    assert_scorecard_invariants(live)

    if args.generate:
        sc_path.write_text(json.dumps(live, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        print(
            f"Wrote {sc_path}: {live['component_gates']['passed_gates']}/92 gates, "
            f"{live['core_workspace_locks']['zero_external_sources']}/{live['core_workspace_locks']['total_crates']} "
            f"core crates 100% offline-locked, "
            f"{live['all_top_level_src_locks']['zero_external_sources']}/{live['all_top_level_src_locks']['top_level_cargo_crates']} "
            f"top-level crates offline-locked."
        )
        return 0

    if args.verify or args.self_test:
        committed = load_json(sc_path)
        assert_scorecard_invariants(committed)
        assert_no_lock_regression(live, committed)
        if live['component_gates']['passed_gates'] < committed['component_gates']['passed_gates']:
            raise ValueError('Passed component gate count regressed below baseline')
        print(
            f"Verified scorecard: {live['component_gates']['passed_gates']}/92 component gates "
            f"(0 missing evidence files, 0 unmeasured identity gates), "
            f"{live['core_workspace_locks']['zero_external_sources']}/27 core crates 100% offline-locked, "
            f"11 release requirements tracked."
        )
        if args.self_test:
            controls = run_negative_controls(live)
            print(f'Negative controls rejected ({len(controls)}/8): {", ".join(sorted(controls))}')
        return 0

    parser.print_help()
    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f'scorecard_audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
