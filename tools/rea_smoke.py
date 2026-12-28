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
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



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
    return (isinstance(value, str) and bool(value)
            and not PurePosixPath(value).is_absolute()
            and not PureWindowsPath(value).is_absolute()
            and not PureWindowsPath(value).drive
            and '..' not in PurePosixPath(value).parts
            and '..' not in PureWindowsPath(value).parts)


def validate_config(config):
    """Return ``config`` unchanged, or raise ValueError naming the defect."""
    label = 'config/rea.json'
    if not isinstance(config, dict):
        raise ValueError(f'Invalid {label}: expected an object')
    version = config.get('version')
    if not isinstance(version, str) or not version:
        raise ValueError(f'Invalid {label}: version must be a non-empty string')
    targets = config.get('targets')
    if not isinstance(targets, dict) or not targets:
        raise ValueError(f'Invalid {label}: targets must be a non-empty object')
    for release, relative in targets.items():
        if not release or not _is_relative_target(relative):
            raise ValueError(
                f'Invalid {label}: target {release!r} must name a '
                'repository-relative artifact path')
    for release in RELEASES:
        if release not in targets:
            raise ValueError(f'Invalid {label}: no target for release {release}')
    for field in _OPTIONAL_STRINGS:
        if field in config and not isinstance(config[field], str):
            raise ValueError(f'Invalid {label}: {field} must be a string')
    profiles = config.get('profiles')
    if profiles is not None:
        if not isinstance(profiles, dict):
            raise ValueError(f'Invalid {label}: profiles must be an object')
        for name, profile in profiles.items():
            if not isinstance(profile, dict):
                raise ValueError(f'Invalid {label}: profile {name!r} must be an object')
            analyzers = profile.get('disabled_analyzers')
            if analyzers is not None and (
                    not isinstance(analyzers, list)
                    or any(not isinstance(item, str) for item in analyzers)):
                raise ValueError(
                    f'Invalid {label}: profile {name!r} disabled_analyzers '
                    'must be a list of strings')
            if 'coverage' in profile and not isinstance(profile['coverage'], str):
                raise ValueError(
                    f'Invalid {label}: profile {name!r} coverage must be a string')
    return config


def load_config(path):
    try:
        text = Path(path).read_bytes().decode('utf-8')
    except (OSError, UnicodeDecodeError) as error:
        raise ValueError(f'Invalid config/rea.json: {error}') from error
    return validate_config(_loads(text, 'config/rea.json'))


def validate_evidence(evidence, expected):
    """Return ``evidence`` unchanged if it attests the expected artifact."""
    if not isinstance(evidence, dict):
        raise ValueError('Invalid REA evidence: expected an object')
    if evidence.get('operation') != 'inspect_rust_binary':
        raise ValueError('Unexpected REA operation')
    if not isinstance(evidence.get('evidence_id'), str) or not evidence['evidence_id']:
        raise ValueError('Invalid REA evidence: evidence_id must be a non-empty string')
    result = evidence.get('normalized_result')
    artifact = result.get('artifact') if isinstance(result, dict) else None
    if not isinstance(artifact, dict):
        raise ValueError('Invalid REA evidence: normalized_result.artifact must be an object')
    # Exact types: True == 1 == 1.0, so equality alone would let a bool or
    # float byte count attest a 1-byte artifact.
    if (artifact.get('sha256') != expected['sha256']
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
            detail = _strip_strict(error.stderr or '')
        raise SystemExit(detail or str(error)) from error


def main(root=ROOT):
    try:
        config = load_config(root / 'config/rea.json')
    except ValueError as error:
        raise SystemExit(str(error)) from error
    version = _strip_strict(_run([sys.executable, str(root / 'tools/rea.py'),
                    '--version']))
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
