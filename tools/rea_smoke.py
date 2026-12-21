#!/usr/bin/env python3
"""Check pinned REA CLI identity and static inspection against authenticated inputs.

Both JSON inputs -- ``config/rea.json`` and the REA inspection evidence --
are read through one validated reader: duplicate keys, non-JSON numbers
and mistyped records fail with a single clean message instead of a raw
``KeyError``/``TypeError`` traceback, a silently last-wins duplicate, or
a bool/float that Python equality conflates with the recorded size.
"""
import json
import math
from pathlib import Path, PurePosixPath, PureWindowsPath
import subprocess
import sys

from artifacts import ROOT, check, load_manifest

RELEASES = ['115']
# Known optional config fields must keep the types the live config writes;
# unknown fields stay tolerated for forward compatibility.
_OPTIONAL_STRINGS = ('package', 'provider', 'preferred_node',
                     'default_target', 'policy')


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'duplicate JSON key {key!r}')
        out[key] = value
    return out


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f'non-finite JSON number {text!r}')
    return value


def _reject_constant(text):
    raise ValueError(f'non-JSON number {text!r}')


def _loads(text, label):
    # Exact str only: json.loads also accepts bytes/bytearray (and a
    # str subclass can spell different text than it compares as), so
    # a non-text spelling must fail cleanly instead of being read.
    if type(text) is not str:
        raise ValueError(f'Invalid {label}: expected JSON text')
    try:
        return json.loads(text, object_pairs_hook=_unique_object,
                          parse_float=_finite_float,
                          parse_constant=_reject_constant)
    except ValueError as error:
        raise ValueError(f'Invalid {label}: {error}') from error


def _is_relative_target(value):
    # Targets name repository artifacts; an absolute or parent-escaping
    # spelling would point the smoke check (and the REA subprocess) at
    # bytes outside the tree the manifest authenticates.
    return (type(value) is str and bool(value)
            and not PurePosixPath(value).is_absolute()
            and not PureWindowsPath(value).is_absolute()
            and not PureWindowsPath(value).drive
            and '..' not in PurePosixPath(value).parts
            and '..' not in PureWindowsPath(value).parts)


def validate_config(config):
    """Return ``config`` unchanged, or raise ValueError naming the defect."""
    label = 'config/rea.json'
    # Exact container/string types throughout: these records are
    # plain JSON values, and a dict/str/list subclass can answer
    # get/items/iteration with spellings other than the ones the
    # check reads (the same reason artifact bytes are exact below).
    if type(config) is not dict or any(type(key) is not str for key in config):
        raise ValueError(f'Invalid {label}: expected an object')
    version = config.get('version')
    if type(version) is not str or not version:
        raise ValueError(f'Invalid {label}: version must be a non-empty string')
    targets = config.get('targets')
    if type(targets) is not dict or not targets:
        raise ValueError(f'Invalid {label}: targets must be a non-empty object')
    for release, relative in targets.items():
        if type(release) is not str or not release or not _is_relative_target(relative):
            raise ValueError(
                f'Invalid {label}: target {release!r} must name a '
                'repository-relative artifact path')
    for release in RELEASES:
        if release not in targets:
            raise ValueError(f'Invalid {label}: no target for release {release}')
    for field in _OPTIONAL_STRINGS:
        if field in config and type(config[field]) is not str:
            raise ValueError(f'Invalid {label}: {field} must be a string')
    profiles = config.get('profiles')
    if profiles is not None:
        if type(profiles) is not dict:
            raise ValueError(f'Invalid {label}: profiles must be an object')
        for name, profile in profiles.items():
            if type(name) is not str or type(profile) is not dict or any(
                    type(key) is not str for key in profile):
                raise ValueError(f'Invalid {label}: profile {name!r} must be an object')
            analyzers = profile.get('disabled_analyzers')
            if analyzers is not None and (
                    type(analyzers) is not list
                    or any(type(item) is not str for item in analyzers)):
                raise ValueError(
                    f'Invalid {label}: profile {name!r} disabled_analyzers '
                    'must be a list of strings')
            if 'coverage' in profile and type(profile['coverage']) is not str:
                raise ValueError(
                    f'Invalid {label}: profile {name!r} coverage must be a string')
    return config


def load_config(path):
    # Path(...) returns PosixPath/WindowsPath, never exact Path, so
    # compare against type(Path()) by identity (a str/Path subclass
    # spelling still refuses).
    if type(path) is not str and type(path) is not type(Path()):
        raise ValueError('Invalid config/rea.json: expected a path')
    try:
        text = Path(path).read_bytes().decode('utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f'Invalid config/rea.json: {error}') from error
    return validate_config(_loads(text, 'config/rea.json'))


def validate_evidence(evidence, expected):
    """Return ``evidence`` unchanged if it attests the expected artifact."""
    if type(evidence) is not dict or any(
            type(key) is not str for key in evidence):
        raise ValueError('Invalid REA evidence: expected an object')
    if type(evidence.get('operation')) is not str or \
            evidence['operation'] != 'inspect_rust_binary':
        raise ValueError('Unexpected REA operation')
    if type(evidence.get('evidence_id')) is not str or not evidence['evidence_id']:
        raise ValueError('Invalid REA evidence: evidence_id must be a non-empty string')
    result = evidence.get('normalized_result')
    artifact = result.get('artifact') if type(result) is dict else None
    if type(artifact) is not dict or any(
            type(key) is not str for key in artifact):
        raise ValueError('Invalid REA evidence: normalized_result.artifact must be an object')
    # Exact types on both sides: True == 1 == 1.0, so equality alone
    # would let a bool/float byte count attest a 1-byte artifact, and
    # a bool expected size would attest it back. A mistyped or
    # incomplete expected record is a clean refusal, not a KeyError.
    if (type(expected) is not dict
            or type(expected.get('sha256')) is not str
            or type(expected.get('size')) is not int
            or type(artifact.get('sha256')) is not str
            or artifact['sha256'] != expected['sha256']
            or type(artifact.get('bytes')) is not int
            or artifact['bytes'] != expected['size']):
        raise ValueError('REA analyzed a different artifact')
    return evidence


def parse_evidence(output, expected):
    return validate_evidence(_loads(output, 'REA evidence'), expected)


def _run(command):
    try:
        return subprocess.check_output(
            command, text=True, encoding='utf-8', stderr=subprocess.PIPE)
    except (OSError, subprocess.CalledProcessError) as error:
        detail = ''
        if isinstance(error, subprocess.CalledProcessError):
            detail = (error.stderr or '').strip()
        raise SystemExit(detail or str(error)) from error


def main(root=ROOT):
    try:
        config = load_config(root / 'config/rea.json')
    except ValueError as error:
        raise SystemExit(str(error)) from error
    version = _run([sys.executable, str(root / 'tools/rea.py'),
                    '--version']).strip()
    if version != config['version']:
        raise SystemExit('Unexpected REA CLI version')
    try:
        manifest = load_manifest(root)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    out = root / 'work/rea-smoke'
    out.mkdir(parents=True, exist_ok=True)
    for release in RELEASES:
        relative = config['targets'][release]
        expected = next((i for i in manifest['files'] if i['path'] == relative), None)
        if expected is None:
            raise SystemExit(f'No provenance/artifacts.json entry for {relative}')
        missing = [field for field in ('size', 'sha256') if field not in expected]
        if missing:
            raise SystemExit(f'provenance/artifacts.json entry for {relative} is missing {", ".join(missing)}')
        try:
            check(root / relative, expected)
        except ValueError as error:
            raise SystemExit(str(error)) from error
        output = _run([sys.executable, str(root / 'tools/rea.py'),
                       'inspect-rust-binary', str(root / relative),
                       '--format', 'json'])
        try:
            evidence = parse_evidence(output, expected)
        except ValueError as error:
            raise SystemExit(str(error)) from error
        (out / f'node-{release}-rust.json').write_text(output, encoding='utf-8', newline='\n')
        print(f"REA {version}: #{release} static input verified ({evidence['evidence_id']})")


if __name__ == '__main__':
    main()
