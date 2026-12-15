"""Deadline-bound JSON-lines reads from an owned subprocess pipe."""
import json
import queue
import threading
import time

def _exact_timeout(timeout):
    if type(timeout) not in (int, float) or not 0 <= timeout < float('inf'):
        raise ValueError('timeout must be an exact finite nonnegative number')
    return timeout


def _exact_request_id(request_id):
    if type(request_id) not in (int, str):
        raise ValueError('request_id must be exact int or text')
    return request_id


class JsonLineReader:
    """Use a blocking pipe reader, since Windows select only accepts sockets.

    The owner must terminate/wait for its subprocess, then join this reader.
    Keeping the blocking read in one thread preserves partial frames on timeout.
    """

    def __init__(self, stream):
        if not callable(getattr(stream, 'readline', None)):
            raise ValueError('stream must provide readline')
        self.lines = queue.Queue()
        self.thread = threading.Thread(target=self._read, args=(stream,), daemon=True)
        self.thread.start()

    def _read(self, stream):
        try:
            while True:
                line = stream.readline()
                if type(line) is not bytes:
                    self.lines.put(OSError('REA stdio frame is not exact bytes'))
                    return
                if not line or not line.endswith(b'\n'):
                    self.lines.put(None)
                    return
                self.lines.put(line)
        except OSError as error:
            self.lines.put(error)

    def receive(self, request_id, timeout=60):
        _exact_request_id(request_id)
        _exact_timeout(timeout)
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
            value = json.loads(line)
            if not isinstance(value, dict):
                raise RuntimeError('REA stdio server sent a non-object JSON frame')
            # JSON true and 1.0 both compare equal to request id 1 in
            # Python; only an id of the same type is this response.
            if type(value.get('id')) is type(request_id) and value.get('id') == request_id:
                if 'error' in value:
                    raise RuntimeError(value['error'])
                if 'result' not in value:
                    raise RuntimeError('REA stdio response has neither result nor error')
                return value['result']
        raise RuntimeError('REA stdio handshake deadline exceeded')

    def join(self, timeout=10):
        _exact_timeout(timeout)
        self.thread.join(timeout)
