"""Deadline-bound JSON-lines reads from an owned subprocess pipe."""
import json
import math
import queue
import threading
import time


def _exact_float(value):
    # float() accepts underscore, surrounding-whitespace and
    # nan/inf spellings ('1_0', ' 1.5 ', 'nan'), so a respelled
    # numeric field reads as a value it does not spell, or as a
    # non-finite value no evidence writer emitted. Evidence
    # numbers are exact ASCII decimal strings; anything else
    # refuses.
    if type(value) is bool:
        raise TypeError('bool is not a numeric field')
    if type(value) is str:
        text = value[1:] if value[:1] in ('+', '-') else value
        mantissa, sep, exponent = text.lower().partition('e')
        digits = mantissa.replace('.', '', 1)
        if (not digits or any(c not in '0123456789' for c in digits)
                or mantissa.count('.') > 1
                or (sep and (not exponent.lstrip('+-')
                             or any(c not in '0123456789'
                                    for c in exponent.lstrip('+-'))))):
            raise ValueError('numeric text is not an exact decimal spelling')
    return float(value)



def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            # Static message: a duplicate key may itself carry a lone
            # surrogate, whose repr would poison the refusal text.
            raise ValueError('duplicate key')
        out[key] = value
    return out


def _require_utf8_text(value):
    # json.loads accepts lone-surrogate escapes ("\ud800") in keys
    # and values at any depth. Such text has no UTF-8 spelling, so
    # it is not a frame this pipe can carry: returning it only
    # defers the failure to a UnicodeEncodeError wherever the
    # caller re-encodes the result. Refuse it here, statically.
    stack = [value]
    while stack:
        item = stack.pop()
        if type(item) is str:
            try:
                item.encode('utf-8')
            except UnicodeEncodeError:
                raise RuntimeError(
                    'REA stdio server sent a frame with lone-surrogate text'
                ) from None
        elif type(item) is dict:
            for key, nested in item.items():
                stack.append(key)
                stack.append(nested)
        elif type(item) is list:
            stack.extend(item)


def _reject_constant(name):
    # json.loads otherwise accepts NaN/Infinity, which are not JSON and
    # no MCP peer may send; a NaN result would pass every equality gate.
    raise ValueError(f'non-JSON constant {name}')


def _finite_float(text):
    # A JSON number past float range (1e999) otherwise decodes to
    # inf/-inf, the same non-finite result the constant check below
    # refuses when it is spelled Infinity.
    value = _exact_float(text)
    if not math.isfinite(value):
        raise ValueError(f'non-finite number {text}')
    return value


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
                           parse_constant=_reject_constant,
                           parse_float=_finite_float)
    except (ValueError, UnicodeDecodeError) as error:
        raise RuntimeError(f'REA stdio server sent an invalid JSON frame: {error}') from error
    if not isinstance(value, dict):
        raise RuntimeError('REA stdio server sent a non-object JSON frame')
    _require_utf8_text(value)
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
        # The read is deadline-bound: a bool/str timeout crashed raw
        # or aliased 1, and NaN/infinity spell no deadline at all
        # (infinity waits forever). Refuse statically, without
        # formatting the rejected value; a negative finite timeout
        # keeps the existing already-expired deadline behaviour.
        if type(timeout) not in (int, float) or not math.isfinite(timeout):
            raise ValueError('timeout must be a finite exact number')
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
