"""The loopback application test uses the same two proof-bearing Clients."""
from search import HERE
from rows import batch, wire, v


def frames():
    first, live = batch(2)
    child, nested = live.proof
    body = live.header.wire() + b'\1' + child.wire() + nested.encode(False)
    assert live.encode().startswith(body)
    rows = [wire([first]), *(b'\1' + v(len(blob)) + blob for _, blob in live.attachments),
            b'\0' + body + b'\0']
    return ''.join(row.hex() + '\n' for row in rows)


if __name__ == '__main__':
    print(frames(), end='')
