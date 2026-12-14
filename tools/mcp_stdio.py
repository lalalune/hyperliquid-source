"""Deadline-bound JSON-lines reads from an owned subprocess pipe."""
import json
import queue
import threading
import time


def _unique_object(pairs):
    # json.loads keeps only the last duplicate key, so a frame carrying
    # two "id" (or "result"/"error") members would be silently read as
    # whichever came last instead of being refused as ambiguous.
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f'duplicate key in REA stdio frame: {key}')
        value[key] = item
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
            try:
                value = json.loads(line, object_pairs_hook=_unique_object)
            except ValueError as error:
                # Malformed JSON, invalid UTF-8 and duplicate keys are
                # transport failures like a closed pipe, not caller bugs:
                # report them as RuntimeError instead of leaking the raw
                # JSONDecodeError/UnicodeDecodeError.
                raise RuntimeError(
                    f'REA stdio server sent a malformed JSON frame: {error}'
                ) from error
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
        self.thread.join(timeout)
