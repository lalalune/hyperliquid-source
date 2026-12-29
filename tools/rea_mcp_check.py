#!/usr/bin/env python3
"""Check the repo-local stdio MCP handshake; launches only an owned REA server.

Every input this gate trusts -- the pinned version in config/rea.json, the
initialize result, the binary_session state and the native-smoke evidence
record -- is read through one validated reader below. The frame reader in
mcp_stdio already refuses duplicate keys and non-JSON constants on the
wire; this module refuses the same shapes in the config file and in the
text-content fallback, and checks the exact types of the fields the
handshake verdict rests on, so a mistyped record fails closed with a
named RuntimeError instead of passing a gate or leaking a raw
KeyError/TypeError/StopIteration traceback.
"""
import argparse
import json
import math
from pathlib import Path
import subprocess
import sys

from artifacts import ROOT
from mcp_stdio import JsonLineReader
import os
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)

PROTOCOL_VERSION = '2025-06-18'


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'duplicate key {key!r}')
        out[key] = value
    return out


def _reject_constant(name):
    raise ValueError(f'non-JSON constant {name}')


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f'non-JSON number {text}')
    return value


def _loads(raw, label):
    """Strict JSON: duplicate keys, NaN/Infinity and 1e999 are refused."""
    try:
        return json.loads(raw, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant,
                          parse_float=_finite_float)
    except (ValueError, UnicodeDecodeError) as error:
        raise RuntimeError(f'Invalid {label}: {error}') from error


def _non_empty_str(value):
    return type(value) is str and bool(value.strip())


def load_expected_version(path):
    """The pinned REA version from config/rea.json, validated whole."""
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise RuntimeError(f'Invalid config/rea.json: {error}') from error
    config = _loads(raw, 'config/rea.json')
    if type(config) is not dict or not _non_empty_str(config.get('version')):
        raise RuntimeError(
            'Invalid config/rea.json: version must be a non-empty string')
    return config['version']


def validate_initialize(result):
    """The negotiated protocol must be the one this check requested."""
    if type(result) is not dict:
        raise RuntimeError('REA initialize result is not an object')
    if result.get('protocolVersion') != PROTOCOL_VERSION:
        raise RuntimeError(
            'REA server negotiated an unexpected protocol version: '
            f"{result.get('protocolVersion')!r}")
    return result['protocolVersion']


def extract_tool_result(call, label, failure=None):
    """One tools/call result: exact isError, strict structured/text body."""
    if type(call) is not dict:
        raise RuntimeError(f'{label} result is not an object')
    is_error = call.get('isError', False)
    if type(is_error) is not bool:
        raise RuntimeError(f'{label} result isError is not a boolean')
    if is_error:
        raise RuntimeError(failure or f'{label} failed')
    structured = call.get('structuredContent')
    if structured is not None:
        if type(structured) is not dict:
            raise RuntimeError(f'{label} structuredContent is not an object')
        return structured
    content = call.get('content')
    if type(content) is list:
        for item in content:
            if type(item) is dict and item.get('type') == 'text':
                if type(item.get('text')) is not str:
                    raise RuntimeError(f'{label} text content is not a string')
                value = _loads(item['text'], f'{label} text content')
                if type(value) is not dict:
                    raise RuntimeError(f'{label} text content is not an object')
                return value
    raise RuntimeError(f'{label} result carries no structured or text content')


def validate_binary_session(state, expected_version):
    """Return (identity, ghidra candidate) from a validated session state.

    `open` must be the exact boolean False: with a truthiness check a
    state of "open": 0, "" or [] passed as "no active target", and a
    missing ghidra candidate or mistyped identity died with a raw
    StopIteration/KeyError instead of this gate's RuntimeError contract.
    """
    if type(state) is not dict or type(state.get('result')) is not dict:
        raise RuntimeError('binary_session state carries no result object')
    result = state['result']
    identity = result.get('server_identity')
    package = identity.get('package') if type(identity) is dict else None
    if type(package) is not dict or 'catalog' not in identity:
        raise RuntimeError('binary_session state carries no server identity')
    if package.get('version') != expected_version or result.get('open') is not False:
        raise RuntimeError('Unexpected REA server version or active target')
    candidates = result.get('analysis_provider_candidates')
    if type(candidates) is not list:
        raise RuntimeError('binary_session state carries no provider candidates')
    ghidra = None
    for candidate in candidates:
        provider = candidate.get('provider') if type(candidate) is dict else None
        if type(provider) is not dict or type(provider.get('id')) is not str:
            raise RuntimeError('analysis provider candidate is malformed')
        if provider['id'] == 'ghidra':
            ghidra = candidate
    if ghidra is None:
        raise RuntimeError('REA server reported no ghidra analysis provider')
    availability = ghidra.get('availability')
    if type(availability) is not dict or not _non_empty_str(availability.get('status')):
        raise RuntimeError('ghidra provider availability is malformed')
    return identity, ghidra


def validate_native_record(record, expected_sha256):
    """Native-smoke evidence must name this artifact, with real pseudocode."""
    subject = record.get('subject') if type(record) is dict else None
    digest = subject.get('digest') if type(subject) is dict else None
    if type(digest) is not dict or digest.get('sha256') != expected_sha256:
        raise RuntimeError('Native evidence belongs to a different artifact')
    if not _non_empty_str(record.get('normalized_result')):
        raise RuntimeError('No visor entrypoint pseudocode returned')
    if not _non_empty_str(record.get('evidence_id')):
        raise RuntimeError('Native evidence carries no evidence_id')
    return record


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--require-ghidra', action='store_true')
    p.add_argument('--native-smoke', action='store_true')
    args = p.parse_args(argv)
    expected = load_expected_version(ROOT / 'config/rea.json')
    work = ROOT / 'work/rea-smoke'
    work.mkdir(parents=True, exist_ok=True)
    with (work / 'mcp-stderr.log').open('wb') as diagnostics:
        launch = [sys.executable, str(ROOT / 'tools/rea.py')]
        if args.native_smoke:
            launch += ['--profile', 'native-smoke']
        launch += ['mcp']
        child = subprocess.Popen(launch, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=diagnostics, cwd=ROOT)
        reader = JsonLineReader(child.stdout)

        def send(value):
            child.stdin.write((json.dumps(value) + '\n').encode())
            child.stdin.flush()

        def receive(request_id, timeout=60):
            return reader.receive(request_id, timeout)

        opened = False
        try:
            send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{
                'protocolVersion':PROTOCOL_VERSION,'capabilities':{},
                'clientInfo':{'name':'hyperliquid-source-smoke','version':'1'}}})
            protocol = validate_initialize(receive(1))
            send({'jsonrpc':'2.0','method':'notifications/initialized'})
            send({'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'binary_session','arguments':{}}})
            state = extract_tool_result(receive(2), 'binary_session')
            identity, ghidra = validate_binary_session(state, expected)
            if args.require_ghidra and ghidra['availability']['status'] != 'available':
                raise RuntimeError('Ghidra is unavailable in the project-local MCP server')
            report = {'protocol': protocol, 'package_version': identity['package']['version'],
                      'catalog': identity['catalog'], 'ghidra': ghidra['availability'],
                      'target_open': False, 'captured_binaries_executed': False}
            if args.native_smoke:
                from rea import target
                target_info = target('visor')
                send({'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'open_binary','arguments':{
                    'path':target_info['path'], 'provider_id':'ghidra'}}})
                extract_tool_result(receive(3), 'open_binary',
                                    'Native smoke could not open the visor')
                opened = True
                from elf_index import entry_file_offset
                entry_offset = entry_file_offset(Path(target_info['path']).read_bytes())
                send({'jsonrpc':'2.0','id':4,'method':'tools/call','params':{
                    'name':'procedure_pseudo_code','arguments':{'procedure':f'file-offset:{entry_offset:#x}'}}})
                native = receive(4, timeout=420)
                _atomic_write_text(work / 'visor-native-call.json', json.dumps(native, indent=2) + '\n', encoding='utf-8', newline='\n')
                record = validate_native_record(
                    extract_tool_result(
                        native, 'procedure_pseudo_code',
                        'Native smoke failed; inspect work/rea-smoke/visor-native-call.json'),
                    target_info['sha256'])
                _atomic_write_text(work / 'visor-native-evidence.json', json.dumps(record, indent=2) + '\n', encoding='utf-8', newline='\n')
                report['entry_file_offset'] = hex(entry_offset)
                report['native_evidence_id'] = record['evidence_id']
                report['native_profile'] = 'native-smoke (reduced analysis)'
            _atomic_write_text(work / 'mcp-handshake.json', json.dumps(report, indent=2) + '\n', encoding='utf-8', newline='\n')
            print(f"REA {expected} stdio MCP handshake passed; Ghidra {ghidra['availability']['status']}.")
        finally:
            cleanup_error = None
            if opened and child.poll() is None:
                try:
                    send({'jsonrpc':'2.0','id':5,'method':'tools/call','params':{'name':'close_binary','arguments':{}}})
                    extract_tool_result(receive(5, timeout=30), 'close_binary',
                                        'Native session cleanup failed')
                except Exception as error:
                    cleanup_error = error
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=10)
            reader.join()
            child.stdout.close()
            child.stdin.close()
            if cleanup_error is not None:
                raise cleanup_error


if __name__ == '__main__':
    main()
