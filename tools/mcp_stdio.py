"""Deadline-bound JSON-lines reads from an owned subprocess pipe."""
import json
import math
import queue
import threading
import time


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'duplicate key {key!r}')
        out[key] = value
    return out


def _reject_constant(name):
    # json.loads otherwise accepts NaN/Infinity, which are not JSON and
    # no MCP peer may send; a NaN result would pass every equality gate.
    raise ValueError(f'non-JSON constant {name}')


def _parse_frame(line):
    """Decode one frame strictly; every malformed shape is a RuntimeError.

    Duplicate keys are refused at any depth: with plain json.loads a
    repeated "id" or "result" silently shadows the earlier value, so a
    frame could answer a request it never named. Invalid UTF-8 and
    malformed JSON likewise surface as the reader's RuntimeError, not a
    leaked UnicodeDecodeError/JSONDecodeError.
    """
    try:
        value = json.loads(line, object_pairs_hook=_unique_object,
                           parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError) as error:
        raise RuntimeError(f'REA stdio server sent an invalid JSON frame: {error}') from error
    if not isinstance(value, dict):
        raise RuntimeError('REA stdio server sent a non-object JSON frame')
    if 'jsonrpc' in value and value['jsonrpc'] != '2.0':
        raise RuntimeError('REA stdio server sent a frame with an unsupported jsonrpc version')
    return value


class JsonLineReader:
    """Use a blocking pipe reader, since Windows select only accepts sockets.

    The owner must terminate/wait for its subprocess, then join this reader.
    Keeping the blocking read in one thread preserves partial frames on timeout.
    """

    def __init__(self, stream):
        self.lines = queue.Queue()
        self.thread = threading.Thread(target=self._read, args=(stream,), daemon=True)
        self.thread.start()

    def _read(self, stream):
        try:
            while True:
                line = stream.readline()
                if not line or not line.endswith(b'\n'):
                    self.lines.put(None)
                    return
                self.lines.put(line)
        except OSError as error:
            self.lines.put(error)

    def receive(self, request_id, timeout=60):
        # The deadline is the contract: True would silently mean one
        # second, inf/NaN would defeat or corrupt it, and a negative or
        # non-numeric value must not masquerade as a peer timeout or leak
        # a TypeError. Refuse before consuming any queued frame.
        # Bound the int arm by identity + cap before any float
        # conversion: math.isfinite(10**400) and monotonic()+timeout
        # both raise raw OverflowError on a huge exact int.
        if not ((type(timeout) is int and 0 <= timeout <= 86400)
                or (type(timeout) is float and math.isfinite(timeout)
                    and 0 <= timeout <= 86400)):
            raise ValueError('timeout must be a finite non-negative number')
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                line = self.lines.get(timeout=remaining)
            except queue.Empty:
                break
            if line is None:
                raise RuntimeError('REA stdio server closed; inspect work/rea-smoke/mcp-stderr.log')
            if isinstance(line, OSError):
                raise RuntimeError('REA stdio pipe read failed') from line
            value = _parse_frame(line)
            # A frame carrying a method is a server request/notification,
            # never this response, even when its id collides with ours.
            if 'method' in value:
                continue
            # JSON true and 1.0 both compare equal to request id 1 in
            # Python; only an id of the same type is this response.
            if type(value.get('id')) is type(request_id) and value.get('id') == request_id:
                # Exactly one of result/error: both present is ambiguous
                # (an "error": null beside a result must not mask it, and
                # a real error beside a result must not be dropped).
                if 'result' in value and 'error' in value:
                    raise RuntimeError('REA stdio response carries both result and error')
                if 'result' not in value and 'error' not in value:
                    raise RuntimeError('REA stdio response has neither result nor error')
                if 'error' in value:
                    raise RuntimeError(value['error'])
                return value['result']
        raise RuntimeError('REA stdio handshake deadline exceeded')

    def join(self, timeout=10):
        self.thread.join(timeout)
