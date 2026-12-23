"""Emit deterministic type 4 boundary results with a local xxHash 0.8.3."""
import ctypes
import sys


def main(library):
    lib = ctypes.CDLL(library)
    if lib.XXH_versionNumber() != 803:
        raise ValueError('expected libxxhash 0.8.3')
    hash64 = lib.XXH3_64bits
    hash64.argtypes = ctypes.c_void_p, ctypes.c_size_t
    hash64.restype = ctypes.c_uint64
    print('payload_length\tXXH3_64bits\ttype4')
    for n in (16, 17, 32, 33, 63, 64, 65, 96, 97, 99, 128, 129, 143, 144,
              199, 239, 240, 241, 256, 257, 1023, 1024, 1025, 2048, 4097):
        block = bytes((7 * i + n + 1) & 255 for i in range(n + 1))
        digest = hash64(block, n)
        checksum = (digest ^ (block[-1] * 0x6B9083D9)) & 0xFFFFFFFF
        print(f'{n}\t{digest:016x}\t{checksum:08x}')


if __name__ == '__main__':
    main(sys.argv[1])
