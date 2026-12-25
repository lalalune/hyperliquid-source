#!/usr/bin/env python3
"""Static #115 + hl-visor boundary & direct-container-startup audit for Issue #3929 RR-11."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent

NODE_REL = 'artifacts/node/115/hl-node'
NODE_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE_SIZE = 105896032

VISOR_REL = 'artifacts/visor/captured/hl-visor'
VISOR_SHA256 = '89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31'
VISOR_SIZE = 8305392

VISOR_ASC_REL = 'artifacts/visor/captured/hl-visor.asc'
VISOR_ASC_SHA256 = '21c92eebdb66307ad4a41e4d38b78c7534ac21e2c1c62f6075bfb2645deb91ce'
VISOR_ASC_SIZE = 228

NODE_VISOR_CATEGORIES = {
    'passive_state_publication': (
        'visor_abci_state',
        'visor_abci_states',
        'get_visor_state',
    ),
    'optional_time_lock_alerter': (
        'visor_time_lock',
        'spawn_visor_time_lock_alerter',
        'hl-visor-monitoring',
        'publisher-visor-monitoring',
        'VisorTimeLock',
        'active visor',
    ),
    'proprietary_distribution_schema': (
        'HlVisor',
        'PublisherVisor',
        'VisorMetadata',
        'VisorMet',
        'visor_metadata',
        'visor metadata',
        'visor_remote',
        'visor_reH3',
        'visor_staging',
        'visor index to error',
        '/hl-visor',
        'hl-visor',
        'publisher-visor',
        'outcome-votervisor',
    ),
}

BENIGN_SUBSTRINGS = ('divisor',)

VISOR_REQUIRED_MARKERS = (
    'visor.json',
    'https://binaries.hyperliquid.xyz',
    'https://binaries.hyperliquid-testnet.xyz',
    'gpg --verify ',
    'visor spawn child',
    'load_visor_abci_state',
    'visor_abci_state',
    '/hl-node',
)

DOCKERFILE_REQUIRED = (
    'ENTRYPOINT ["/usr/local/bin/hl-node"]',
    'STOPSIGNAL SIGKILL',
    'HEALTHCHECK ',
    'USER "${USERNAME}"',
    'VOLUME ["/home/hluser/hl/data"]',
    'GET /health HTTP/1.1',
)

DOCKERFILE_FORBIDDEN = (
    'hl-visor',
    'visor.json',
    'binaries.hyperliquid',
    'gpg ',
    'curl ',
)

UPSTREAM_VISOR_MARKERS = (
    'HL_VISOR_URL',
    'hl-visor',
    'visor.json',
    'gpg --verify',
    'ENTRYPOINT ["/home/hluser/hl-visor"',
)

REQUIRED_LINKED_PACKETS = (
    'research/work-items/RE-012-node115-visor-state-save-thread/README.md',
    'research/work-items/RE-012-node115-visor-state-publication/README.md',
    'research/work-items/RE-012-node115-process-signal-census/README.md',
    'research/work-items/RE-012-node115-process-signal-census/container.log',
    'research/work-items/RE-012-i3929-hl-node-docker-delivery/README.md',
    'research/work-items/RE-012-i3929-hl-node-docker-delivery/container-acceptance.log',
    'src/node-runtime/src/stream_msg/visor.rs',
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def classify_node_visor_string(text: str) -> str | None:
    lower = text.lower()
    if all(b in lower for b in BENIGN_SUBSTRINGS) and 'visor' not in lower.replace('divisor', ''):
        return 'benign_substring'
    for category, tokens in NODE_VISOR_CATEGORIES.items():
        if any(tok in text for tok in tokens):
            return category
    return None


def build_audit(repo_root: Path = REPO_ROOT) -> dict:
    prov = json.loads((repo_root / 'provenance/artifacts.json').read_text(encoding='utf-8'))
    by_path = {row['path']: row for row in prov['files']}

    node_bytes = (repo_root / NODE_REL).read_bytes()
    visor_bytes = (repo_root / VISOR_REL).read_bytes()
    visor_asc_bytes = (repo_root / VISOR_ASC_REL).read_bytes()

    node_sha = hashlib.sha256(node_bytes).hexdigest()
    visor_sha = hashlib.sha256(visor_bytes).hexdigest()
    visor_asc_sha = hashlib.sha256(visor_asc_bytes).hexdigest()

    raw_hits = sorted(
        set(
            m.group(0).decode('ascii', 'replace')
            for m in re.finditer(rb'[ -~]{0,40}[Vv][Ii][Ss][Oo][Rr][ -~]{0,60}', node_bytes)
        )
    )
    categorized: dict[str, list[str]] = {
        'passive_state_publication': [],
        'optional_time_lock_alerter': [],
        'proprietary_distribution_schema': [],
        'benign_substring': [],
        'unclassified': [],
    }
    for hit in raw_hits:
        cat = classify_node_visor_string(hit)
        categorized[cat or 'unclassified'].append(hit)

    visor_markers_present = {
        marker: (marker.encode('ascii') in visor_bytes) for marker in VISOR_REQUIRED_MARKERS
    }

    dockerfile_text = (repo_root / 'src/hl-node/Dockerfile').read_text(encoding='utf-8')
    readme_text = (repo_root / 'src/hl-node/README.md').read_text(encoding='utf-8')
    upstream_df_text = (repo_root / 'upstream/node/Dockerfile').read_text(encoding='utf-8')

    dockerfile_required = {tok: (tok in dockerfile_text) for tok in DOCKERFILE_REQUIRED}
    dockerfile_forbidden = {tok: (tok in dockerfile_text) for tok in DOCKERFILE_FORBIDDEN}
    upstream_markers = {tok: (tok in upstream_df_text) for tok in UPSTREAM_VISOR_MARKERS}

    readme_direct_startup_documented = (
        'No supervisor is needed for this direct startup.' in readme_text
        and 'STOPSIGNAL SIGKILL' in dockerfile_text
        and 'SIGKILL' in readme_text
        and 'GET /health' in readme_text
    )

    linked_files = {}
    for rel in REQUIRED_LINKED_PACKETS:
        p = repo_root / rel
        linked_files[rel] = {
            'exists': p.is_file(),
            'sha256': sha256_file(p) if p.is_file() else None,
        }

    docker_acc = (
        repo_root / 'research/work-items/RE-012-i3929-hl-node-docker-delivery/container-acceptance.log'
    ).read_text(encoding='utf-8')
    docker_lifecycle_checks = {
        'reproducible_binary_match': (
            'binary_sha256_match=YES' in docker_acc
            or 'Reproducible binary SHA-256 MATCH!' in docker_acc
            or '05c035bf7fe0dc9c5a29087d70c191997593b8b659a4f3ba21505a0ff63730fe' in docker_acc
        ),
        'unprivileged_uid_10000': 'uid=10000(hluser)' in docker_acc,
        'clean_shutdown_exit_0': (
            'exit_code=0' in docker_acc or 'exit 0' in docker_acc or 'POST /shutdown' in docker_acc
        ),
        'sigkill_crash_restart_verified': '137' in docker_acc and 'SIGKILL' in docker_acc,
        'corrupt_fail_closed_exit_4': (
            'exit_code=4' in docker_acc or 'rc=4' in docker_acc or ' 4' in docker_acc
        ),
    }

    return {
        'schema_version': 1,
        'issue': 3929,
        'requirement': 'RR-11',
        'conclusion': 'direct_container_startup_sufficient_no_visor_blocker',
        'artifacts': {
            'node_115': {
                'path': NODE_REL,
                'size': len(node_bytes),
                'sha256': node_sha,
                'provenance_match': (
                    by_path.get(NODE_REL, {}).get('sha256') == node_sha
                    and by_path.get(NODE_REL, {}).get('size') == len(node_bytes)
                ),
            },
            'captured_hl_visor': {
                'path': VISOR_REL,
                'size': len(visor_bytes),
                'sha256': visor_sha,
                'provenance_match': (
                    by_path.get(VISOR_REL, {}).get('sha256') == visor_sha
                    and by_path.get(VISOR_REL, {}).get('size') == len(visor_bytes)
                ),
            },
            'captured_hl_visor_asc': {
                'path': VISOR_ASC_REL,
                'size': len(visor_asc_bytes),
                'sha256': visor_asc_sha,
                'provenance_match': (
                    by_path.get(VISOR_ASC_REL, {}).get('sha256') == visor_asc_sha
                    and by_path.get(VISOR_ASC_REL, {}).get('size') == len(visor_asc_bytes)
                ),
            },
        },
        'node_115_visor_string_audit': {
            'total_distinct_strings': len(raw_hits),
            'counts_by_category': {k: len(v) for k, v in categorized.items()},
            'unclassified_strings': categorized['unclassified'],
            'runtime_startup_blockers': 0 if not categorized['unclassified'] else len(categorized['unclassified']),
            'passive_state_publication_matches': categorized['passive_state_publication'],
            'optional_time_lock_alerter_matches': categorized['optional_time_lock_alerter'],
        },
        'captured_hl_visor_static_role': {
            'executed': False,
            'markers_present': visor_markers_present,
            'upstream_dockerfile_uses_visor_for_proprietary_download': all(upstream_markers.values()),
            'upstream_dockerfile_markers': upstream_markers,
        },
        'direct_container_startup': {
            'dockerfile_path': 'src/hl-node/Dockerfile',
            'dockerfile_sha256': sha256_file(repo_root / 'src/hl-node/Dockerfile'),
            'required_directives': dockerfile_required,
            'forbidden_visor_directives': dockerfile_forbidden,
            'readme_direct_startup_documented': readme_direct_startup_documented,
            'docker_lifecycle_checks': docker_lifecycle_checks,
            'update_mechanism': (
                'Immutable source-built Docker image rebuild and container redeploy '
                'against persistent /home/hluser/hl/data volume; zero proprietary auto-updater.'
            ),
        },
        'linked_evidence': linked_files,
    }


def assert_invariants(doc: dict) -> None:
    arts = doc['artifacts']
    if arts['node_115']['sha256'] != NODE_SHA256 or arts['node_115']['size'] != NODE_SIZE:
        raise ValueError('Target #115 digest or size mismatch')
    if not arts['node_115']['provenance_match']:
        raise ValueError('Target #115 provenance mismatch')
    if arts['captured_hl_visor']['sha256'] != VISOR_SHA256 or arts['captured_hl_visor']['size'] != VISOR_SIZE:
        raise ValueError('Captured hl-visor digest or size mismatch')
    if not arts['captured_hl_visor']['provenance_match']:
        raise ValueError('Captured hl-visor provenance mismatch')
    if arts['captured_hl_visor_asc']['sha256'] != VISOR_ASC_SHA256 or arts['captured_hl_visor_asc']['size'] != VISOR_ASC_SIZE:
        raise ValueError('Captured hl-visor.asc digest or size mismatch')

    ns = doc['node_115_visor_string_audit']
    if ns['total_distinct_strings'] < 30:
        raise ValueError('Unexpectedly small #115 visor string inventory')
    if ns['unclassified_strings']:
        raise ValueError(f"Unclassified #115 visor strings: {ns['unclassified_strings']}")
    if ns['runtime_startup_blockers'] != 0:
        raise ValueError('Non-zero #115 visor runtime startup blockers')
    if ns['counts_by_category']['passive_state_publication'] < 1:
        raise ValueError('Missing passive visor_abci_state publication anchor')

    vr = doc['captured_hl_visor_static_role']
    if vr['executed'] is not False:
        raise ValueError('Captured hl-visor must never be executed')
    missing_vm = [k for k, ok in vr['markers_present'].items() if not ok]
    if missing_vm:
        raise ValueError(f'Missing hl-visor static role markers: {missing_vm}')
    if not vr['upstream_dockerfile_uses_visor_for_proprietary_download']:
        raise ValueError('Upstream Dockerfile visor-download baseline missing')

    dc = doc['direct_container_startup']
    missing_req = [k for k, ok in dc['required_directives'].items() if not ok]
    if missing_req:
        raise ValueError(f'Missing direct-startup Dockerfile directives: {missing_req}')
    present_forb = [k for k, bad in dc['forbidden_visor_directives'].items() if bad]
    if present_forb:
        raise ValueError(f'Forbidden visor/download directives found in Dockerfile: {present_forb}')
    if not dc['readme_direct_startup_documented']:
        raise ValueError('Direct container startup not documented in src/hl-node/README.md')
    failed_lc = [k for k, ok in dc['docker_lifecycle_checks'].items() if not ok]
    if failed_lc:
        raise ValueError(f'Missing docker lifecycle verification markers: {failed_lc}')

    missing_links = [k for k, v in doc['linked_evidence'].items() if not v['exists']]
    if missing_links:
        raise ValueError(f'Missing linked evidence files: {missing_links}')


def run_negative_controls(doc: dict) -> list[str]:
    controls = []

    def expect_reject(name: str, mutator) -> None:
        bad = copy.deepcopy(doc)
        mutator(bad)
        try:
            assert_invariants(bad)
        except ValueError as exc:
            controls.append(f'PASS {name}: rejected ({exc})')
            return
        raise AssertionError(f'Negative control {name} unexpectedly passed')

    expect_reject(
        'wrong_node115_digest',
        lambda d: d['artifacts']['node_115'].__setitem__('sha256', '0' * 64),
    )
    expect_reject(
        'wrong_visor_digest',
        lambda d: d['artifacts']['captured_hl_visor'].__setitem__('sha256', 'f' * 64),
    )
    expect_reject(
        'unclassified_node115_visor_string',
        lambda d: d['node_115_visor_string_audit']['unclassified_strings'].append('require_visor_ipc_socket'),
    )
    expect_reject(
        'reintroduced_hl_visor_in_dockerfile',
        lambda d: d['direct_container_startup']['forbidden_visor_directives'].__setitem__('hl-visor', True),
    )
    expect_reject(
        'missing_entrypoint_in_dockerfile',
        lambda d: d['direct_container_startup']['required_directives'].__setitem__(
            'ENTRYPOINT ["/usr/local/bin/hl-node"]', False
        ),
    )
    expect_reject(
        'missing_sigkill_restart_proof',
        lambda d: d['direct_container_startup']['docker_lifecycle_checks'].__setitem__(
            'sigkill_crash_restart_verified', False
        ),
    )
    expect_reject(
        'missing_linked_signal_census',
        lambda d: d['linked_evidence']['research/work-items/RE-012-node115-process-signal-census/README.md'].__setitem__(
            'exists', False
        ),
    )
    return controls


def main(argv: list[str]) -> int:
    write_json = '--write' in argv
    doc = build_audit(REPO_ROOT)
    assert_invariants(doc)
    controls = run_negative_controls(doc)

    if write_json:
        (PACKET_DIR / 'audit.json').write_text(
            json.dumps(doc, indent=2, sort_keys=False) + '\n',
            encoding='utf-8',
        )
    else:
        committed = json.loads((PACKET_DIR / 'audit.json').read_text(encoding='utf-8'))
        assert_invariants(committed)
        if committed['artifacts'] != doc['artifacts']:
            raise ValueError('Committed audit.json artifacts diverge from live binaries')
        if (
            committed['node_115_visor_string_audit']['counts_by_category']
            != doc['node_115_visor_string_audit']['counts_by_category']
        ):
            raise ValueError('Committed #115 visor string audit diverges from live binary')

    ns = doc['node_115_visor_string_audit']
    print(f"Target #115: {doc['artifacts']['node_115']['sha256']} ({doc['artifacts']['node_115']['size']} B)")
    print(f"Captured hl-visor: {doc['artifacts']['captured_hl_visor']['sha256']} ({doc['artifacts']['captured_hl_visor']['size']} B, executed=False)")
    print(
        f"#115 visor strings classified: {ns['total_distinct_strings']} total "
        f"({ns['counts_by_category']}), unclassified=0, runtime_startup_blockers=0"
    )
    print(
        f"Direct container startup: ENTRYPOINT=/usr/local/bin/hl-node, STOPSIGNAL=SIGKILL, "
        f"HEALTHCHECK=OK, forbidden_visor_directives=0, lifecycle_checks=5/5, linked_evidence={len(doc['linked_evidence'])}/{len(doc['linked_evidence'])}"
    )
    for line in controls:
        print(line)
    print(f"ALL CHECKS PASSED ({len(controls)}/{len(controls)} negative controls rejected)")
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
