#!/usr/bin/env python3
"""Deterministic Source, Ownership, Dependency & License BOM audit for node #115.

Issue #3929 (Release Requirements #1, #3, #5): verifies source-tree ownership
closure against research/components.json, offline Cargo.lock zero-external-source
containment for src/hl-node, SPDX license and bundled license-file coverage across
all first-party and vendored crates, provenance/imports.json and provenance/sources.json
records, and absence of proprietary captured binary transplantation in src/.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import tomllib

TARGET_ARTIFACT_PATH = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PERMISSIVE_VENDOR_LICENSES = frozenset({
    'MIT',
    'MIT OR Apache-2.0',
    'MIT/Apache-2.0',  # legacy Cargo spelling of OR
    'Apache-2.0 OR MIT',
    'Unlicense OR MIT',
    'BSD-2-Clause OR Apache-2.0 OR MIT',
    'CC0-1.0 OR MIT-0 OR Apache-2.0',
    '(MIT OR Apache-2.0) AND Unicode-3.0',
    'CC0-1.0',
    'BSD-3-Clause',
    'Zlib',
    'Apache-2.0',
    'Apache-2.0/MIT',  # legacy Cargo spelling of OR
    'BSD-3-Clause AND BSD-2-Clause',
    'ISC',
    'MIT/Apache-2.0/BSD-3-Clause',
})
LICENSE_FILE_TOKENS = ('license', 'copying', 'unlicense')


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=_unique_object)


def test_only_module(path: Path) -> bool:
    """Whether every module declaring this file (directly or via an ancestor) gates it under `#[cfg(test)]`."""
    if path.name == 'mod.rs':
        mod_name = path.parent.name
        base = path.parent.parent
    else:
        mod_name = path.stem
        base = path.parent
    parents = [base / name for name in ('mod.rs', 'lib.rs', 'main.rs')]
    parents.append(base.with_suffix('.rs'))
    declared = re.compile(
        r'((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?mod\s+'
        + re.escape(mod_name)
        + r'\s*;'
    )
    matches = [
        (parent, m[1])
        for parent in parents
        if parent.is_file() and parent != path
        for m in declared.finditer(parent.read_text(encoding='utf-8'))
    ]
    return bool(matches) and all(
        '#[cfg(test)]' in attributes or test_only_module(parent)
        for parent, attributes in matches
    )


def without_test_functions(text: str) -> str:
    """Blank `#[test]` functions, keeping line numbers.

    Relies on rustfmt's layout: the body ends at the first `}` indented like the
    attribute. Without such a line the text is kept, so it is still audited.
    """
    lines = text.split('\n')
    index = 0
    while index < len(lines):
        if lines[index].strip() == '#[test]':
            closing = lines[index][: len(lines[index]) - len(lines[index].lstrip())] + '}'
            end = next((i for i in range(index + 1, len(lines)) if lines[i].rstrip() == closing), None)
            if end is not None:
                lines[index:end + 1] = [''] * (end + 1 - index)
                index = end
        index += 1
    return '\n'.join(lines)


def build_bom(repo_root: Path) -> dict:
    repo_root = Path(repo_root).resolve()
    artifacts = load_json(repo_root / 'provenance/artifacts.json')
    target_row = next(
        (row for row in artifacts['files'] if row['path'] == TARGET_ARTIFACT_PATH),
        None,
    )
    if target_row is None or target_row['sha256'] != TARGET_SHA256:
        raise ValueError(f'Target #115 artifact identity mismatch: {target_row}')

    components_doc = load_json(repo_root / 'research/components.json')
    imports_doc = load_json(repo_root / 'provenance/imports.json')
    sources_doc = load_json(repo_root / 'provenance/sources.json')

    root_license = repo_root / 'LICENSE'
    if not root_license.is_file():
        raise ValueError('Missing repository root LICENSE file')
    root_license_sha256 = sha256_file(root_license)

    src_dir = repo_root / 'src'
    src_subdirs = sorted(p.name for p in sorted(src_dir.iterdir()) if p.is_dir())
    cargo_top_dirs = sorted(
        d for d in src_subdirs if (src_dir / d / 'Cargo.toml').is_file()
    )
    bare_rs_dirs = sorted(set(src_subdirs) - set(cargo_top_dirs))

    # Ownership reconciliation against research/components.json
    path_to_components = {}
    for comp in components_doc['components']:
        for impl_path in comp.get('implementation_paths', []):
            path_to_components.setdefault(impl_path, []).append(comp['id'])
    for owners in path_to_components.values():
        owners.sort()

    src_impl_paths = {f'src/{d}' for d in src_subdirs}
    comp_src_paths = {p for p in path_to_components if p.startswith('src/')}
    unlisted_src_dirs = sorted(src_impl_paths - comp_src_paths)
    missing_component_src_paths = sorted(comp_src_paths - src_impl_paths)

    # Scan all Cargo.toml files under src/
    all_manifests = sorted(src_dir.rglob('Cargo.toml'))
    vendored_manifests = [m for m in all_manifests if 'vendor' in m.parts]
    top_manifests = [m for m in all_manifests if m.parent.parent == src_dir]
    nested_manifests = [
        m for m in all_manifests if m not in vendored_manifests and m not in top_manifests
    ]

    # Parse src/hl-node/Cargo.toml and Cargo.lock
    hl_node_toml_path = src_dir / 'hl-node/Cargo.toml'
    hl_node_lock_path = src_dir / 'hl-node/Cargo.lock'
    hl_node_toml = tomllib.loads(hl_node_toml_path.read_text(encoding='utf-8'))
    hl_node_lock = tomllib.loads(hl_node_lock_path.read_text(encoding='utf-8'))
    lock_packages = hl_node_lock.get('package', [])
    external_lock_sources = sorted(
        p['name'] for p in lock_packages if 'source' in p
    )
    lock_key_set = {(p['name'], p['version']) for p in lock_packages}

    # Every first-party Cargo.lock under src/ (not only hl-node's) must resolve offline.
    first_party_locks = sorted(
        lock for lock in sorted(src_dir.rglob('Cargo.lock'))
        if 'vendor' not in lock.parts and 'target' not in lock.parts
    )
    first_party_lock_external_sources = []
    for lock in first_party_locks:
        for pkg in tomllib.loads(lock.read_text(encoding='utf-8')).get('package', []):
            if 'source' in pkg:
                first_party_lock_external_sources.append(
                    f"{lock.relative_to(repo_root).as_posix()}: {pkg['name']}@{pkg['version']} {pkg['source']}"
                )
    lock_name_set = {p['name'] for p in lock_packages}

    patched_crates = sorted(
        hl_node_toml.get('patch', {}).get('crates-io', {}).keys()
    )
    hl_node_direct_deps = sorted(hl_node_toml.get('dependencies', {}).keys())

    # Index all manifests by (name, version) and path
    manifest_records = []
    vendored_records = []
    missing_license_field = []
    workspace_roots = []
    missing_vendor_license_files = []
    non_permissive_vendor_licenses = []
    external_dep_specifiers = []

    license_counts_first_party = {}
    license_counts_vendored = {}
    pkg_to_rel_dir = {}

    for m in all_manifests:
        rel_manifest = m.relative_to(repo_root).as_posix()
        rel_dir = m.parent.relative_to(repo_root).as_posix()
        doc = tomllib.loads(m.read_text(encoding='utf-8'))
        pkg = doc.get('package', {})
        pkg_name = pkg.get('name')
        pkg_version = pkg.get('version')
        lic = pkg.get('license') or pkg.get('license-file')
        is_vendored = m in vendored_manifests
        kind = (
            'vendored'
            if is_vendored
            else ('top-level' if m in top_manifests else 'nested-subcrate')
        )

        if pkg_name and pkg_version:
            pkg_to_rel_dir.setdefault((pkg_name, pkg_version), []).append(rel_dir)

        lic_files = sorted(
            f.name
            for f in sorted(m.parent.iterdir())
            if f.is_file() and any(tok in f.name.lower() for tok in LICENSE_FILE_TOKENS)
        ) or sorted(  # REUSE layout: LICENSES/<SPDX id>.txt
            f.relative_to(m.parent).as_posix() for f in sorted(m.parent.glob('LICENSES/*.txt'))
        )

        if is_vendored:
            if not lic:
                non_permissive_vendor_licenses.append((rel_manifest, None))
            else:
                license_counts_vendored[lic] = license_counts_vendored.get(lic, 0) + 1
                if lic not in PERMISSIVE_VENDOR_LICENSES:
                    non_permissive_vendor_licenses.append((rel_manifest, lic))
            if not lic_files:
                missing_vendor_license_files.append(rel_manifest)
            vendored_records.append({
                'name': pkg_name,
                'version': pkg_version,
                'path': rel_dir,
                'license': lic,
                'license_files': lic_files,
                'in_hl_node_lock': (pkg_name, pkg_version) in lock_key_set,
                'manifest_sha256': sha256_file(m),
            })
        else:
            if 'package' not in doc and 'workspace' in doc:
                workspace_roots.append(rel_manifest)  # no package to license; members are checked
            elif not lic:
                missing_license_field.append(rel_manifest)
                license_counts_first_party['(inherited-repo-MIT)'] = (
                    license_counts_first_party.get('(inherited-repo-MIT)', 0) + 1
                )
            else:
                license_counts_first_party[lic] = (
                    license_counts_first_party.get(lic, 0) + 1
                )
            for section in ('dependencies', 'dev-dependencies', 'build-dependencies'):
                for dep_name, spec in sorted(doc.get(section, {}).items()):
                    is_ext = isinstance(spec, str) or (
                        isinstance(spec, dict) and 'path' not in spec
                    )
                    if is_ext:
                        optional = isinstance(spec, dict) and bool(spec.get('optional'))
                        external_dep_specifiers.append({
                            'manifest': rel_manifest,
                            'section': section,
                            'dependency': dep_name,
                            'optional': optional,
                            'patched_in_hl_node': dep_name in patched_crates,
                            'patched_in_manifest': dep_name
                            in doc.get('patch', {}).get('crates-io', {}),
                            'spec': spec,
                        })

        manifest_records.append({
            'manifest': rel_manifest,
            'kind': kind,
            'name': pkg_name,
            'version': pkg_version,
            'license': lic,
            'in_hl_node_lock': (pkg_name, pkg_version) in lock_key_set,
        })

    # Classify hl-node Cargo.lock packages
    hl_node_locked_top = []
    hl_node_locked_nested = []
    hl_node_locked_vendored = []
    hl_node_locked_unresolved = []

    top_keys = {
        (r['name'], r['version']) for r in manifest_records if r['kind'] == 'top-level'
    }
    nested_keys = {
        (r['name'], r['version'])
        for r in manifest_records
        if r['kind'] == 'nested-subcrate'
    }
    vend_keys = {
        (r['name'], r['version']) for r in manifest_records if r['kind'] == 'vendored'
    }

    for pkg in sorted(lock_packages, key=lambda p: (p['name'], p['version'])):
        key = (pkg['name'], pkg['version'])
        if key in vend_keys:
            hl_node_locked_vendored.append(f"{pkg['name']}@{pkg['version']}")
        elif key in top_keys:
            hl_node_locked_top.append(f"{pkg['name']}@{pkg['version']}")
        elif key in nested_keys:
            hl_node_locked_nested.append(f"{pkg['name']}@{pkg['version']}")
        else:
            hl_node_locked_unresolved.append(f"{pkg['name']}@{pkg['version']}")

    unlinked_top_crates = sorted(
        {
            'path': f"src/{Path(r['manifest']).parts[1]}",
            'name': r['name'],
            'components': path_to_components.get(f"src/{Path(r['manifest']).parts[1]}", []),
        }
        for r in manifest_records
        if r['kind'] == 'top-level' and not r['in_hl_node_lock']
    ) if False else sorted(
        [
            {
                'path': f"src/{Path(r['manifest']).parts[1]}",
                'name': r['name'],
                'components': path_to_components.get(
                    f"src/{Path(r['manifest']).parts[1]}", []
                ),
            }
            for r in manifest_records
            if r['kind'] == 'top-level' and not r['in_hl_node_lock']
        ],
        key=lambda row: row['path'],
    )


    def _classify_unlinked(row):
        crate_dir = repo_root / row['path']
        cargo_toml = crate_dir / 'Cargo.toml'
        if not cargo_toml.is_file():
            return 'no_cargo_toml'
        text = cargo_toml.read_text(encoding='utf-8', errors='replace')
        has_lib = (crate_dir / 'src' / 'lib.rs').is_file() or bool(
            re.search(r'^\[lib\]', text, re.MULTILINE)
        )
        if not has_lib:
            return 'binary_only_probe'
        m_lib = re.search(r'^\[lib\][\s\S]*?^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if m_lib and m_lib.group(1) == 'bincode_fork':
            return 'symbol_name_collision_probe'
        if re.search(r'tokio\s*=\s*\{[^}]*"=1\.44\.2"', text) or 'crate-type = ["cdylib"' in text:
            return 'incompatible_pinned_probe'
        return 'unlinked_compatible_library'

    unlinked_by_reason = {}
    for row in unlinked_top_crates:
        reason = _classify_unlinked(row)
        row['reason'] = reason
        unlinked_by_reason[reason] = unlinked_by_reason.get(reason, 0) + 1
    unlinked_compatible_libraries = [
        row['path'] for row in unlinked_top_crates if row['reason'] == 'unlinked_compatible_library'
    ]

    # Proprietary binary transplantation & unsafe audit across first-party src/
    prod_include_hits = []
    prod_artifact_refs = []
    test_artifact_refs = []
    forbid_unsafe_files = 0
    prod_unsafe_files = []

    for rs in sorted(src_dir.rglob('*.rs')):
        if 'vendor' in rs.parts:
            continue
        rel = rs.relative_to(repo_root).as_posix()
        is_test = (
            'tests' in rs.relative_to(src_dir).parts
            or rs.name.endswith('_tests.rs')
            or rs.name == 'tests.rs'
            or test_only_module(rs)
        )
        text = rs.read_text(encoding='utf-8', errors='replace')
        if '#![forbid(unsafe_code)]' in text:
            forbid_unsafe_files += 1
        prod_text = (
            text if is_test
            else without_test_functions(text.split('#[cfg(test)]', 1)[0])
        )
        file_has_unsafe = False
        for lineno, line in enumerate(prod_text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith('//') or stripped.startswith('*'):
                continue
            if not is_test and ('include_bytes!' in line or 'include_str!' in line):
                prod_include_hits.append({'file': rel, 'line': lineno, 'code': stripped})
            if 'artifacts/node' in line or 'artifacts/visor' in line:
                hit = {'file': rel, 'line': lineno, 'code': stripped}
                if is_test:
                    test_artifact_refs.append(hit)
                else:
                    prod_artifact_refs.append(hit)
            if not is_test and re.search(
                r'\bunsafe\s*\{|\bunsafe\s+fn\b|\bunsafe\s+impl\b', line
            ):
                file_has_unsafe = True
        if file_has_unsafe:
            prod_unsafe_files.append(rel)

    # Dockerfile pinned offline check
    dockerfile = src_dir / 'hl-node/Dockerfile'
    dockerfile_text = dockerfile.read_text(encoding='utf-8')
    dockerfile_froms = [
        line.strip()
        for line in dockerfile_text.splitlines()
        if line.strip().startswith('FROM ')
    ]
    dockerfile_all_digest_pinned = bool(dockerfile_froms) and all(
        '@sha256:' in line for line in dockerfile_froms
    )
    dockerfile_forbidden = [
        tok
        for tok in ('curl ', 'wget ', 'binaries.hyperliquid', 'hyperliquid-dex')
        if tok in dockerfile_text
    ]

    # Provenance imports & pinned upstream sources summary
    imports_files = imports_doc['files']
    imports_with_origin = sum(1 for item in imports_files if 'origin' in item)
    imports_with_license = sum(1 for item in imports_files if 'license' in item)
    sources_repos = [
        {
            'path': repo['path'],
            'commit': repo['commit'],
            'url': repo.get('url'),
        }
        for repo in sources_doc['repositories']
    ]

    return {
        'schema_version': 1,
        'issue': 3929,
        'target': {
            'path': TARGET_ARTIFACT_PATH,
            'sha256': TARGET_SHA256,
            'size': target_row['size'],
        },
        'repository_license': {
            'path': 'LICENSE',
            'spdx': 'MIT',
            'sha256': root_license_sha256,
        },
        'ownership_reconciliation': {
            'components_count': len(components_doc['components']),
            'src_top_level_dirs': len(src_subdirs),
            'src_cargo_top_level_dirs': len(cargo_top_dirs),
            'src_bare_rs_dirs': len(bare_rs_dirs),
            'registered_src_dirs': len(src_impl_paths & comp_src_paths),
            'unlisted_src_dirs': unlisted_src_dirs,
            'missing_component_src_paths': missing_component_src_paths,
        },
        'manifest_inventory': {
            'total_cargo_manifests': len(all_manifests),
            'top_level_manifests': len(top_manifests),
            'nested_subcrate_manifests': len(nested_manifests),
            'vendored_manifests': len(vendored_manifests),
            'first_party_license_counts': dict(sorted(license_counts_first_party.items())),
            'vendored_license_counts': dict(sorted(license_counts_vendored.items())),
            'first_party_workspace_roots': workspace_roots,
            'first_party_missing_explicit_license_count': len(missing_license_field),
            'first_party_missing_explicit_license': missing_license_field,
            'vendored_missing_license_files': missing_vendor_license_files,
            'vendored_non_permissive_licenses': non_permissive_vendor_licenses,
            'first_party_cargo_locks': len(first_party_locks),
            'first_party_lock_external_sources': first_party_lock_external_sources,
        },
        'hl_node_workspace': {
            'cargo_toml_sha256': sha256_file(hl_node_toml_path),
            'cargo_lock_sha256': sha256_file(hl_node_lock_path),
            'direct_dependencies_count': len(hl_node_direct_deps),
            'patched_crates_io_count': len(patched_crates),
            'lock_packages_total': len(lock_packages),
            'lock_external_sources': external_lock_sources,
            'lock_top_level_first_party_count': len(hl_node_locked_top),
            'lock_nested_first_party_count': len(hl_node_locked_nested),
            'lock_vendored_third_party_count': len(hl_node_locked_vendored),
            'lock_unresolved_packages': hl_node_locked_unresolved,
            'unlinked_top_level_crates_count': len(unlinked_top_crates),
            'unlinked_top_level_crates': unlinked_top_crates,
            'unlinked_top_level_crates_by_reason': dict(sorted(unlinked_by_reason.items())),
            'unlinked_compatible_library_crates': unlinked_compatible_libraries,
            'bare_rs_dirs_list': bare_rs_dirs,
            'dockerfile_sha256': sha256_file(dockerfile),
            'dockerfile_froms': dockerfile_froms,
            'dockerfile_all_digest_pinned': dockerfile_all_digest_pinned,
            'dockerfile_forbidden_tokens': dockerfile_forbidden,
        },
        'vendored_crates': vendored_records,
        'external_dep_specifiers_in_src': external_dep_specifiers,
        'proprietary_isolation': {
            'prod_include_bytes_or_str': prod_include_hits,
            'prod_artifact_binary_refs': prod_artifact_refs,
            'test_artifact_refs': test_artifact_refs,
            'forbid_unsafe_code_files': forbid_unsafe_files,
            'prod_unsafe_files_count': len(prod_unsafe_files),
            'prod_unsafe_files': prod_unsafe_files,
        },
        'provenance_manifests': {
            'imports_json_sha256': sha256_file(repo_root / 'provenance/imports.json'),
            'imports_file_count': len(imports_files),
            'imports_with_explicit_origin': imports_with_origin,
            'imports_with_explicit_license': imports_with_license,
            'sources_json_sha256': sha256_file(repo_root / 'provenance/sources.json'),
            'pinned_repositories': sources_repos,
        },
    }


def assert_bom_invariants(bom: dict) -> None:
    own = bom['ownership_reconciliation']
    if own['unlisted_src_dirs']:
        raise ValueError(f"Unlisted src/ dirs remain: {own['unlisted_src_dirs']}")
    if own['missing_component_src_paths']:
        raise ValueError(
            f"Missing component src/ paths: {own['missing_component_src_paths']}"
        )
    ws = bom['hl_node_workspace']
    if ws['lock_external_sources']:
        raise ValueError(
            f"External Cargo.lock sources found: {ws['lock_external_sources']}"
        )
    if ws['lock_unresolved_packages']:
        raise ValueError(
            f"Unresolved Cargo.lock packages: {ws['lock_unresolved_packages']}"
        )
    if not ws['dockerfile_all_digest_pinned'] or ws['dockerfile_forbidden_tokens']:
        raise ValueError('Dockerfile failed pinned offline/no-binary checks')
    mi = bom['manifest_inventory']
    if mi['first_party_lock_external_sources']:
        raise ValueError(
            f"External sources in first-party Cargo.lock files: {mi['first_party_lock_external_sources']}"
        )
    if mi['vendored_missing_license_files']:
        raise ValueError(
            f"Vendored crates missing license file: {mi['vendored_missing_license_files']}"
        )
    if mi['vendored_non_permissive_licenses']:
        raise ValueError(
            f"Non-permissive vendored licenses: {mi['vendored_non_permissive_licenses']}"
        )
    if mi['first_party_missing_explicit_license']:
        raise ValueError(
            'First-party manifests missing package.license: '
            f"{mi['first_party_missing_explicit_license']}"
        )
    iso = bom['proprietary_isolation']
    if iso['prod_include_bytes_or_str']:
        raise ValueError(
            f"Production include_bytes!/include_str! found: {iso['prod_include_bytes_or_str']}"
        )
    if iso['prod_artifact_binary_refs']:
        raise ValueError(
            f"Production artifact binary refs found: {iso['prod_artifact_binary_refs']}"
        )
    for ref in iso['test_artifact_refs']:
        if 'hl-node' in ref['code'] or 'hl-visor' in ref['code']:
            raise ValueError(f"Test embeds proprietary binary: {ref}")


def run_negative_controls(live_bom: dict) -> dict:
    """Verify every release-requirement invariant fails closed on corruption."""
    controls = {}

    def expect_fail(name, mutator):
        doc = json.loads(json.dumps(live_bom))
        mutator(doc)
        try:
            assert_bom_invariants(doc)
        except ValueError as err:
            controls[name] = str(err)
            return
        raise AssertionError(f'Negative control unexpectedly passed: {name}')

    expect_fail(
        'external_cargo_lock_source',
        lambda d: d['hl_node_workspace']['lock_external_sources'].append('tokio'),
    )
    expect_fail(
        'external_source_in_any_src_lock',
        lambda d: d['manifest_inventory']['first_party_lock_external_sources'].append(
            'src/node115-foo/Cargo.lock: serde@1.0.0 registry+https://github.com/rust-lang/crates.io-index'
        ),
    )
    expect_fail(
        'unlisted_src_directory',
        lambda d: d['ownership_reconciliation']['unlisted_src_dirs'].append('src/unowned'),
    )
    expect_fail(
        'missing_vendored_license_file',
        lambda d: d['manifest_inventory']['vendored_missing_license_files'].append(
            'src/hl-node/vendor/foo/Cargo.toml'
        ),
    )
    expect_fail(
        'non_permissive_vendored_license',
        lambda d: d['manifest_inventory']['vendored_non_permissive_licenses'].append(
            ['src/hl-node/vendor/foo/Cargo.toml', 'Proprietary']
        ),
    )
    expect_fail(
        'first_party_manifest_without_license',
        lambda d: d['manifest_inventory']['first_party_missing_explicit_license'].append(
            'src/node115-foo/Cargo.toml'
        ),
    )
    expect_fail(
        'production_include_bytes_transplantation',
        lambda d: d['proprietary_isolation']['prod_include_bytes_or_str'].append(
            {'file': 'src/hl-node/src/main.rs', 'line': 1, 'code': 'include_bytes!("hl-node")'}
        ),
    )
    expect_fail(
        'unpinned_dockerfile_base',
        lambda d: d['hl_node_workspace'].__setitem__('dockerfile_all_digest_pinned', False),
    )
    source = (
        '#[test]\nfn reads_log() {\n    include_str!("target.log");\n}\n'
        'fn production() {\n    include_bytes!("hl-node");\n}\n'
    )
    kept = without_test_functions(source)
    if 'target.log' in kept or 'include_bytes!("hl-node")' not in kept:
        raise AssertionError('Test-function filter hid production code or kept test code')
    if without_test_functions('#[test]\nfn open() { include_bytes!("x")') == '':
        raise AssertionError('Unterminated test function escaped the audit')
    controls['production_include_after_test_function'] = 'production line kept for audit'
    return controls


def assert_monotonic_against_snapshot(live: dict, snapshot: dict) -> None:
    if live['target'] != snapshot['target']:
        raise ValueError('Target #115 artifact metadata changed')
    if live['repository_license'] != snapshot['repository_license']:
        raise ValueError('Repository root LICENSE changed')
    if (
        live['ownership_reconciliation']['src_top_level_dirs']
        < snapshot['ownership_reconciliation']['src_top_level_dirs']
    ):
        raise ValueError('src/ top-level directory count regressed below baseline')
    if (
        live['hl_node_workspace']['lock_packages_total']
        < snapshot['hl_node_workspace']['lock_packages_total']
    ):
        raise ValueError('hl-node Cargo.lock package count regressed below baseline')
    if (
        len(live['vendored_crates'])
        < len(snapshot['vendored_crates'])
    ):
        raise ValueError('Vendored crate count regressed below baseline')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--generate', action='store_true', help='Write bom.json')
    parser.add_argument('--verify', action='store_true', help='Verify live SBOM invariants + snapshot')
    parser.add_argument('--exact-snapshot', action='store_true', help='Require exact equality with bom.json')
    parser.add_argument(
        '--self-test', action='store_true', help='Verify live SBOM + negative controls'
    )
    args = parser.parse_args()

    packet_dir = Path(__file__).resolve().parent
    repo_root = packet_dir.parents[2]
    bom_path = packet_dir / 'bom.json'

    live = build_bom(repo_root)
    assert_bom_invariants(live)

    if args.generate:
        bom_path.write_text(json.dumps(live, indent=2) + '\n', encoding='utf-8')
        print(f'Wrote {bom_path} ({len(live["vendored_crates"])} vendored crates, '
              f'{live["hl_node_workspace"]["lock_packages_total"]} locked hl-node packages)')
        return 0

    if args.verify or args.self_test or args.exact_snapshot:
        committed = load_json(bom_path)
        assert_bom_invariants(committed)
        assert_monotonic_against_snapshot(live, committed)
        if args.exact_snapshot and committed != live:
            raise ValueError('Committed bom.json drifted from live repository state')
        print(
            f"Verified SBOM: {live['ownership_reconciliation']['registered_src_dirs']}/"
            f"{live['ownership_reconciliation']['src_top_level_dirs']} src/ dirs owned, "
            f"{live['hl_node_workspace']['lock_packages_total']} offline hl-node lock packages "
            f"(0 external sources), {live['manifest_inventory']['first_party_cargo_locks']} first-party "
            f"Cargo.lock files offline, {len(live['vendored_crates'])} vendored crates licensed, "
            f"0 production binary/include_bytes references."
        )
        if args.self_test:
            controls = run_negative_controls(live)
            print(f'Negative controls rejected ({len(controls)}/9): {", ".join(sorted(controls))}')
        return 0

    parser.print_help()
    return 2


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, AssertionError) as exc:
        print(f'audit: {exc}', file=sys.stderr)
        raise SystemExit(1)
