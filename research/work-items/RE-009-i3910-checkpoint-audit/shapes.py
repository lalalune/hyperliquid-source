"""Offline acceptance inputs with explicit expected element bytes, independent of Rust serializers."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ADDRESS = bytes(range(0x41, 0x55))
HASH = bytes(range(0xa0, 0xc0))
BALANCE = bytes(range(32))
EMPTY = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')


def text(blob):
    b = blob.encode()
    return (bytes([0xa0 + len(b)]) if len(b) < 32 else bytes([0xd9, len(b)])) + b


def binary(b):
    return bytes([0xc4, len(b)]) + b


def sequence(b):
    return bytes([0xdc, 0, len(b)]) + b


def account_field(field, encoded):
    return b'\x81' + text(field) + encoded


def account(balance=bytes(32), nonce=0, code=EMPTY):
    return ADDRESS + balance + nonce.to_bytes(8, 'big') + code


def cases():
    # The outer "account" dispatch uses exact map aliases. The typed binary
    # balance reader and the code hash reader have different value visitors.
    yield 'empty', 'Ea', b'\x80', account()
    yield 'nonce', 'Ea', account_field('n', b'\x2a'), account(nonce=42)
    yield 'balance-bin', 'Ea', account_field('b', binary(BALANCE)), account(BALANCE)
    yield 'balance-bin-long-key', 'Ea', account_field('balance', binary(BALANCE)), account(BALANCE)
    yield 'balance-bin-31', 'Ea', account_field('b', binary(BALANCE[:31])), None
    yield 'balance-bin-33', 'Ea', account_field('b', binary(BALANCE + b'!')), None
    yield 'balance-array', 'Ea', account_field('b', sequence(BALANCE)), None
    yield 'balance-array-long-key', 'Ea', account_field('balance', sequence(BALANCE)), None
    yield 'balance-array-positional', 'Ea', b'\x91' + sequence(BALANCE), None
    yield 'balance-hex', 'Ea', account_field('b', text(BALANCE.hex())), None
    yield 'balance-utf8', 'Ea', account_field('b', text('A' * 32)), None
    yield 'code-bin', 'Ea', account_field('c', binary(HASH)), account(code=HASH)
    yield 'code-array', 'Ea', account_field('c', sequence(BALANCE)), account(code=BALANCE)
    yield 'code-array-31', 'Ea', account_field('c', sequence(BALANCE[:31])), None
    yield 'code-array-33-byte', 'Ea', account_field('c', sequence(BALANCE + b'!')), None
    yield 'code-array-33-nil', 'Ea', account_field('c', sequence(BALANCE + b'\xc0')), account(code=BALANCE)
    yield 'code-array-34', 'Ea', account_field('c', sequence(BALANCE + b'\xc0!')), None
    for name, value, want in [('plain', HASH.hex(), HASH), ('lower', '0x' + HASH.hex().upper(), HASH),
                              ('upper', '0X' + HASH.hex(), None), ('odd', HASH.hex()[:-1], None),
                              ('short', HASH.hex()[:-2], None), ('long', HASH.hex() + '00', None),
                              ('bad', 'zz' + HASH.hex()[2:], None)]:
        yield 'code-text-' + name, 'Ea', account_field('code_hash', text(value)), account(code=want) if want else None
    yield 'code-positional', 'Ea', b'\x93' + binary(BALANCE) + b'\x2a' + text(HASH.hex()), account(BALANCE, 42, HASH)
    yield 'duplicate-alias', 'Ea', b'\x82\xa1c' + binary(HASH) + text('code_hash') + text(HASH.hex()), None
    yield 'trailing-byte', 'Ea', account_field('c', text(HASH.hex())) + b'\xc1', account(code=HASH)
    code = bytes.fromhex('5b6080')
    yield 'raw', 'Ec', binary(code), HASH + code
    yield 'array', 'Ec', b'\x93\x5b\x60\xcc\x80', HASH + code
    yield 'empty-raw', 'Ec', binary(b''), HASH
    yield 'empty-text', 'Ec', text(''), HASH
    yield 'empty-prefix', 'Ec', text('0x'), HASH
    yield 'bad-prefix', 'Ec', text('0X'), None
    yield 'plain', 'Ec', text(code.hex()), HASH + code
    yield 'lower', 'Ec', text('0x' + code.hex().upper()), HASH + code
    yield 'upper', 'Ec', text('0X' + code.hex()), None
    yield 'odd', 'Ec', text('abc'), None
    yield 'invalid', 'Ec', text('0xgg'), None
    yield 'truncated', 'Ec', b'\xc4\x02\xff', None
    yield 'one-byte', 'Ec', text('ef'), HASH + b'\xef'
    for label, b, valid in [('short', b'\xef\x01', False), ('eip-22', b'\xef\x01\x00' + ADDRESS[:-1], False),
                            ('eip-23', b'\xef\x01\x00' + ADDRESS, True),
                            ('eip-24', b'\xef\x01\x00' + ADDRESS + b'\0', False),
                            ('version', b'\xef\x01\x01' + ADDRESS, False)]:
        for mode, val in [('raw', binary(b)), ('hex', text('0x' + b.hex()))]:
            yield label + '-' + mode, 'Ec', val, HASH + b if valid else None


    for p, label in [('0X', 'upper'), ('0x', 'lower')]:
        # Prefix-shaped binary is data in all three readers.
        b = p.encode() + b'11' * 15
        yield 'balance-bin-' + label, 'Ea', account_field('b', binary(b)), account(b)
        yield 'code-bin-' + label, 'Ea', account_field('c', binary(b)), account(code=b)
        yield 'raw-' + label, 'Ec', binary(b), HASH + b
        yield 'balance-text-' + label, 'Ea', account_field('b', text(p + HASH.hex())), None
    for p in ['0x0X', '0x0x', '0X0x', '0X0X']:
        yield 'code-text-' + p, 'Ea', account_field('c', text(p + HASH.hex())), None
        yield 'repeated-' + p, 'Ec', text(p + 'ff'), None
    # Even a length-correct repeated prefix must fail the hex digit check.
    yield 'code-prefix-in-digits', 'Ea', account_field('c', text('0x0X' + HASH[1:].hex())), None
    yield 'empty-double-prefix', 'Ec', text('0x0X'), None
    # rmp-serde replays an invalid UTF-8 STR marker as bytes.
    for b, label in [(b'\xff' * 32, 'invalid-utf8'), (b'0X\xff' + b'0' * 29, 'invalid-utf8-0X')]:
        marker = b'\xd9\x20' + b
        yield 'balance-' + label, 'Ea', account_field('b', marker), account(b)
        yield 'code-' + label, 'Ea', account_field('c', marker), account(code=b)
        yield label, 'Ec', marker, HASH + b
    # The extra u8 probe ignores an error, not an extra successfully decoded byte.
    for label, probe, valid in [('negative', b'\xff', True), ('256', b'\xcd\x01\x00', True),
                                ('255', b'\xcc\xff', False), ('bool', b'\xc2', True)]:
        val = b'\xdc\x00\x21' + BALANCE + probe
        yield 'code-array-33-' + label, 'Ea', account_field('c', val), account(code=BALANCE) if valid else None


def vectors():
    yield 'label\ttable\tkey_suffix\tmessagepack\texpected'
    for label, table, row, result in cases():
        key = ADDRESS if table == 'Ea' else HASH
        yield '\t'.join([label, table, key.hex(), row.hex(), result.hex() if result else '-'])


if __name__ == '__main__':
    print('\n'.join(vectors()))
