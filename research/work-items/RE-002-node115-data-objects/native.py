#!/usr/bin/env python3
"""Compare read-only tables of locked public C and assembly sources with .rodata.

The node's GCC 13.3 build of these libraries is not repeated here. A table's
content does not depend on the compiler, so clang compiles the unmodified
sources for x86_64-unknown-linux-gnu and each named read-only object of at
least 32 bytes without relocations is looked up in .rodata. The object is
found by content, so equality is proven and placement is not. Placement is
tested separately: does registered native-library code refer to the address?
"""
import bisect
import hashlib
import json
from pathlib import Path
import pickle
import subprocess
import sys

import objects
import scan

REGISTRY = next(sorted((Path.home() / '.cargo/registry/src').glob('index.crates.io-*')))
OUT = scan.ROOT / 'work/dobj/native'
CC = ['/usr/bin/clang', '--target=x86_64-unknown-linux-gnu', '-O2', '-w', '-ffreestanding', '-fPIC', '-c',
      '-fdata-sections', '-mno-sse4.2']
HEADERS = {
    'string.h': 'void*memcpy(void*,const void*,size_t);void*memset(void*,int,size_t);void*memmove(void*,const void*,size_t);'
                'int memcmp(const void*,const void*,size_t);size_t strlen(const char*);int strcmp(const char*,const char*);'
                'char*strcat(char*,const char*);char*strcpy(char*,const char*);void*memchr(const void*,int,size_t);char*strerror(int);',
    'stdlib.h': 'void*malloc(size_t);void*calloc(size_t,size_t);void free(void*);void*realloc(void*,size_t);void abort(void);'
                'void exit(int);char*getenv(const char*);int abs(int);void qsort(void*,size_t,size_t,int(*)(const void*,const void*));',
    'stdio.h': 'typedef struct _F FILE;extern FILE*stdin,*stdout,*stderr;int fprintf(FILE*,const char*,...);int printf(const char*,...);'
               'int fflush(FILE*);int fclose(FILE*);FILE*fopen(const char*,const char*);FILE*fdopen(int,const char*);'
               'size_t fread(void*,size_t,size_t,FILE*);size_t fwrite(const void*,size_t,size_t,FILE*);int ferror(FILE*);'
               'int fgetc(FILE*);int ungetc(int,FILE*);int sprintf(char*,const char*,...);int snprintf(char*,size_t,const char*,...);\n#define EOF (-1)\n#define SEEK_SET 0\n#define SEEK_CUR 1\n#define SEEK_END 2',
    'assert.h': '#define assert(x) ((void)0)', 'errno.h': 'extern int errno;\n#define ENOMEM 12\n#define EINVAL 22',
    'math.h': 'double log(double);double pow(double,double);double fabs(double);', 'ctype.h': 'int isdigit(int);',
    'time.h': 'typedef long time_t,clock_t;clock_t clock(void);time_t time(time_t*);\n#define CLOCKS_PER_SEC 1000000',
    'unistd.h': 'int close(int);long read(int,void*,size_t);long write(int,const void*,size_t);long lseek(int,long,int);typedef long ssize_t;',
    'fcntl.h': '', 'sys/types.h': 'typedef long ssize_t;typedef long off_t;', 'pthread.h': '',
}
# crate directory, globbed sources, include directories, options from the crate's build script
SETS = [
    ('secp256k1-sys-0.10.0', ['depend/secp256k1/src/precomputed_*.c', 'depend/secp256k1/src/secp256k1.c'],
     ['depend/secp256k1', 'depend/secp256k1/include', 'depend/secp256k1/src'],
     ['-DECMULT_WINDOW_SIZE=15', '-DECMULT_GEN_PREC_BITS=4', '-DENABLE_MODULE_RECOVERY=1']),
    ('secp256k1-sys-0.11.0', ['depend/secp256k1/src/precomputed_*.c', 'depend/secp256k1/src/secp256k1.c'],
     ['depend/secp256k1', 'depend/secp256k1/include', 'depend/secp256k1/src'],
     ['-DECMULT_WINDOW_SIZE=15', '-DECMULT_GEN_PREC_BITS=4', '-DENABLE_MODULE_RECOVERY=1', '-include', 'stdio.h']),
    ('zstd-sys-2.0.13+zstd.1.5.6', ['zstd/lib/*/*.c'], ['zstd/lib', 'zstd/lib/common', 'zstd/lib/legacy'],
     ['-DZSTD_LEGACY_SUPPORT=1', '-DZSTD_DISABLE_ASM']),
    ('lz4-sys-1.9.4', ['liblz4/lib/*.c'], ['liblz4/lib'], []),
    ('bzip2-sys-0.1.13+1.0.8', ['bzip2-1.0.8/*.c'], ['bzip2-1.0.8'], ['-DBZ_NO_STDIO', '-D_FILE_OFFSET_BITS=64']),
    ('libz-sys-1.1.22', ['src/zlib/*.c'], ['src/zlib'], []),
    ('blst-0.3.17', ['blst/src/server.c'], ['blst/src'], ['-D__BLST_PORTABLE__']),
    ('blst-0.3.17', ['blst/build/elf/*x86_64.s'], [], []),
    ('blake3-1.8.5', ['c/*_x86-64_unix.S'], ['c'], []),
]


def tables(obj):
    for name, typ, _, sec, value, size in obj.syms:
        if 0 < sec < len(obj.secs) and size >= 32 and typ == 1:
            s = obj.secs[sec]
            if s[2] & 7 == 2 or s[2] & 0xf == 2:
                if not any(value <= r[0] < value + size for r in obj.rela(sec)):
                    yield name, obj.body(sec)[value:value + size], s[6]


def main():
    node = scan.Node()
    ro = node.by['.rodata']
    raw = node.raw('.rodata')
    include = OUT / 'include'
    for name, text in HEADERS.items():
        path = include / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'#pragma once\n#include <stddef.h>\n{text}\n')
    cache = scan.load()
    refs = cache['refs']
    slots = {slot: row[2] for slot, row in node.relocations().items() if not row[1]}
    by_target = {}
    for fn, _, target, _, _ in zip(*[iter(refs)] * 5):
        target = slots.get(target, target) if node.section(target) == '.got' else target
        if ro['address'] <= target < ro['address'] + ro['size']:
            by_target.setdefault(target, set()).add(fn)
    places = sorted(by_target)
    windows = {w['start']: w for w in json.loads((scan.ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']}
    found, missed, log = {}, [], []
    for crate, globs, includes, options in SETS:
        base = REGISTRY / crate
        files = sorted({f for g in globs for f in sorted(base.glob(g))})
        built = failed = 0
        for file in files:
            out = OUT / crate / (file.name + '.o')
            out.parent.mkdir(parents=True, exist_ok=True)
            run = subprocess.run([*CC, *options, '-isystem', str(include), *(f'-I{base / i}' for i in includes),
                                  str(file), '-o', str(out)], capture_output=True, text=True)
            if run.returncode:
                failed += 1
                log.append(f'{crate}/{file.name}: {run.stderr.strip().splitlines()[0][-160:] if run.stderr else "failed"}')
                continue
            built += 1
            for name, body, align in tables(objects.Object(file.name, out.read_bytes())):
                if not body.strip(b'\0') or len(set(body)) < 4:
                    continue
                at, hits = raw.find(body), []
                while at >= 0 and len(hits) < 9:
                    if (ro['address'] + at) % min(align, 32) == 0:
                        hits.append(ro['address'] + at)
                    at = raw.find(body, at + 1)
                if not hits:
                    missed.append((crate, file.name, name, len(body)))
                for va in hits:
                    users = {cache['funcs'][f][0] 
                             for t in places[bisect.bisect_left(places, va):bisect.bisect_left(places, va + len(body))]
                             for f in by_target[t]}
                    named = sorted(u for u in users if windows.get(u, {}).get('dependency') == 'native-libraries')
                    old = found.get((va, len(body)))
                    if old is None or len(named) > len(old['users']):
                        found[va, len(body)] = {'crate': crate, 'file': file.name, 'symbol': name, 'hits': len(hits),
                                                'users': named, 'sha256': hashlib.sha256(body).hexdigest()}
        log.append(f'{crate}: {built} files compiled, {failed} not')
    (scan.CACHE / 'native.pickle').write_bytes(pickle.dumps({'found': found, 'missed': missed, 'log': log}))
    covered = set()
    for (va, size), row in found.items():
        covered.update(range(va, va + size))
    print('\n'.join(log))
    print(f'{len(found)} objects equal, {len(covered)} bytes; referenced by registered native code: '
          f'{sum(bool(r["users"]) for r in found.values())} objects, '
          f'{sum(k[1] for k, r in found.items() if r["users"])} bytes; {len(missed)} compiled objects have no equal content')
    for row in sorted(missed, key=lambda r: -r[3])[:25]:
        print('  missed', *row)


if __name__ == '__main__':
    sys.exit(main())
