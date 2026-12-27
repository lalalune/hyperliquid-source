"""Authenticate node #115 lock tracking, both TLS forms and the lazy OnceLock path."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
liner = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-liner/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

read = liner['read_at']
Build = liner['shared']['common']['Build']
ROOTS = {
    0x154cd10: ('LockId7is_held', 'LockId::is_held', None),
    0x15d3ff0: ('LocalKey', 'LocalKey::with lock identity check', 'rust-std'),
    0x15d3300: ('LocalKey', 'LocalKey::with held stack snapshot', 'rust-std'),
    0x476a290: ('LocalKey', 'LocalKey::with held stack snapshot', 'rust-std'),
    **{a: ('FnOnce9call_once', 'lock TLS accessor', 'rust-core') for a in (0x154d330, 0x4774fa0)},
    **{a: ('native5eager7destroy', 'held stack release', 'rust-std')
       for a in (0x15b6ca0, 0x26a05d0, 0x4780330, 0x4e39190)},
    **{a: ('OnceLock', 'lazy lock initialization', 'rust-std') for a in (0x15d3214, 0x15d32ae)},
    0x15d8450: ('vtable.shim', 'lazy lock initializer shim', 'rust-core'),
    0x15d2ed0: ('Once15call_once_force', 'lazy lock initializer callback', 'rust-std'),
}
GOT = {
    0x64e09a8: ('18panic_access_error', 0x5c9d1c0),
    0x64e0510: ('10linux_like8register', 0x5ca0d20),
    0x64e1090: ('30panic_already_mutably_borrowed', 0x1680ba0),
    0x64df498: ('12handle_error', 0x141e264),
    0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df9f0: ('4Once4call', 0x5c87d50),
    0x64e1078: ('LockId3new17h', 0x154c700),
    0x64df830: ('13unwrap_failed', 0x1680c10),
}
LOC = {
    0x6401130: ('library/std/src/sync/once.rs', 219, 20),
    0x64011e8: ('library/std/src/sync/once.rs', 219, 49),
    0x6401240: ('library/std/src/thread/local.rs', 479, 25),
    0x6496440: ('library/std/src/thread/local.rs', 479, 25),
    0x6401258: ('base/src/lazy_mutex.rs', 35, 29),
    0x6401540: ('base/src/lock_id.rs', 115, 74),
    0x6496458: ('base/src/lock_id.rs', 115, 74),
    0x64015b8: ('base/src/lock_id.rs', 52, 49),
}
# Selected linked instructions, including unmatched callers. No mask here.
SITES = {
    0x154c71d: "f0480fc1053237fb04",  # lock xadd qword ptr [rip + 0x4fb3732], rax
    0x154c726: "f30f6f02",  # movdqu xmm0, xmmword ptr [rdx]
    0x154c72a: "8b4a10",  # mov ecx, dword ptr [rdx + 0x10]
    0x154c737: "4889442438",  # mov qword ptr [rsp + 0x38], rax
    0x154c73c: "c644244000",  # mov byte ptr [rsp + 0x40], 0
    0x154cb4f: "49894620",  # mov qword ptr [r14 + 0x20], rax
    0x15519ee: "48ff0d5be7f904",  # dec qword ptr [rip + 0x4f9e75b]
    0x1551a46: "f0480fb10d11e7f904",  # lock cmpxchg qword ptr [rip + 0x4f9e711], rcx
    0x1551b05: "486bc070",  # imul rax, rax, 0x70
    0x1551b21: "4d395c05a8",  # cmp qword ptr [r13 + rax - 0x58], r11
    0x1551b54: "ff159edef804",  # call qword ptr [rip + 0x4f8de9e]
    0x1551b74: "7452",  # je 0x1551bc8
    0x1551b89: "4d39df",  # cmp r15, r11
    0x1551bab: "ff1547def804",  # call qword ptr [rip + 0x4f8de47]
    0x1551bc2: "0f85f8feffff",  # jne 0x1551ac0
    0x1551ab6: "488905c3e6f904",  # mov qword ptr [rip + 0x4f9e6c3], rax
    0x1552121: "488d3d495aeffe",  # lea rdi, [rip - 0x110a5b7]
    0x155213b: "488d352035eefe",  # lea rsi, [rip - 0x111cae0]
    0x1552209: "488d159314eefe",  # lea rdx, [rip - 0x111eb6d]
    0x154c2d9: "807f2000",  # cmp byte ptr [rdi + 0x20], 0
    0x154c2dd: "0f847c010000",  # je 0x154c45f
    0x154c2ff: "488d3db21aeb04",  # lea rdi, [rip + 0x4eb1ab2]
    0x154c313: "e8d87d0800",  # call 0x15d40f0
    0x154c347: "e8b46f0800",  # call 0x15d3300
    0x154c458: "e8532f0200",  # call 0x156f3b0
    0x154c4b9: "e8f22e0200",  # call 0x156f3b0
    0x15d34d5: "75c9",  # jne 0x15d34a0
    0x15d34d7: "48c78424b000000000000000",  # mov qword ptr [rsp + 0xb0], 0
    0x15d34fb: "41b401",  # mov r12b, 1
    0x15d351a: "eb56",  # jmp 0x15d3572
    0x15d3559: "e822c7f6ff",  # call 0x153fc80
    0x15d36d6: "496bcd38",  # imul rcx, r13, 0x38
    0x15d3704: "4c896d18",  # mov qword ptr [rbp + 0x18], r13
    0x15d371c: "4584e4",  # test r12b, r12b
    0x153fcb9: "4c8d7638",  # lea r14, [rsi + 0x38]
    0x153fcf5: "ff152512fa04",  # call qword ptr [rip + 0x4fa1225]
    0x153fd07: "74a7",  # je 0x153fcb0
    0x153fd28: "bae0000000",  # mov edx, 0xe0
    0x153fd9d: "ff157d11fa04",  # call qword ptr [rip + 0x4fa117d]
    0x153fdb0: "74ae",  # je 0x153fd60
    0x154b496: "488db42490000000",  # lea rsi, [rsp + 0x90]
    0x154b5d2: "0f8445020000",  # je 0x154b81d
    0x154b840: "e974050000",  # jmp 0x154bdb9
    0x154b65f: "f0480fb10df84afa04",  # lock cmpxchg qword ptr [rip + 0x4fa4af8], rcx
    0x154b683: "488db424d0000000",  # lea rsi, [rsp + 0xd0]
    0x154b7c8: "747b",  # je 0x154b845
    0x154b922: "bae0000000",  # mov edx, 0xe0
    0x154bbde: "744d",  # je 0x154bc2d
    0x154bc2d: "4c8b7c2430",  # mov r15, qword ptr [rsp + 0x30]
    0x154bd30: "486bd670",  # imul rdx, rsi, 0x70
    0x154bda0: "48ff05d943fa04",  # inc qword ptr [rip + 0x4fa43d9]
    0x154bdb9: "49c70700000000",  # mov qword ptr [r15], 0
    0x156f430: "6449894618",  # mov qword ptr fs:[r14 + 0x18], rax
    0x156f47a: "483b4818",  # cmp rcx, qword ptr [rax + 0x18]
    0x156f497: "ff155b05f704",  # call qword ptr [rip + 0x4f7055b]
    0x156f49f: "7516",  # jne 0x156f4b7
    0x14c2a69: "ff1571d50105",  # call qword ptr [rip + 0x501d571]
    0x14c2a71: "7468",  # je 0x14c2adb
    0x14c2a87: "488d3d0060f8fe",  # lea rdi, [rip - 0x107a000]
    0x14c2ac4: "b001",  # mov al, 1
    0x14c2b1d: "e89e970800",  # call 0x154c2c0
    0x14c2b2f: "e8e0061100",  # call 0x15d3214
    0x15d4249: "e832baf6ff",  # shared filter
    0x14c2c18: "e8c3980800",  # second payload wrapper
    0x14c2c2a: "e87f061100",  # second cold initializer
}


def context(im):
    for site, raw in SITES.items():
        require(read(im, site, len(raw)//2) == bytes.fromhex(raw), f"site {site:#x}")
    phoff, = struct.unpack_from('<Q', im.blob, 32)
    stride, count = struct.unpack_from('<HH', im.blob, 54)
    segments = [struct.unpack_from('<II6Q', im.blob, phoff + i * stride) for i in range(count)]
    tls, = [seg for seg in segments if seg[0] == 7]
    require((tls[3],tls[6],tls[7]) == (im.named['.tdata']['address'],0x1180,16), 'TLS segment')
    bss = im.named['.bss']
    require(bss['address'] <= 0x64ffe58 <= bss['address'] + bss['size'] - 8, 'serial counter')
    require(0x64ffe58 not in im.relative(), 'initial serial')
    for site, data in {
        0x4336a3: b'\x03Id(\xc0\x02, \xc0\x02, \xc0\x01)\0',
        0x435662: b'\x08unknown(\xc0\x01)\0',
        0x448a8e: b'\x0clazy mutex: \xc0\x01\n\0',
        0x469c49: b'lock ordering violationsrecursive lock',
        0x467870: b'bad lock_id',
    }.items():
        require(read(im, site, len(data)) == data, 'message')
    for site, expected in {0x64dffe0: 0x154cd10, 0x64e0f20: 0x154b3b0,
                           0x63fddb8: 0x154d330, 0x64965f8: 0x4774fa0,
                           0x63fde10: 0x1551df0, 0x64e1088: 0x15516f0}.items():
        require(im.relative()[site] == expected, 'context relocation')
    require(read(im, 0x63fddf8, 24) == struct.pack('<QQQ', 0, 32, 8), 'identity vtable')
    for owner, destroy in [(0x156f3b0, 0x15b6ca0), (0x26e2610, 0x26a05d0),
                           (0x4787f20, 0x4780330), (0x4ecd950, 0x4e39190)]:
        require(im.exact_fde(owner)[1] == owner + 515, 'pop size')
        require(read(im, owner + 29, 7) == bytes.fromhex('49c7c680eeffff'), 'pop TLS')
        require(read(im, owner + 77, 7) == b'\x48\x8d\x35' + struct.pack('<i', destroy - owner - 84),
                'pop destructor')
    owners = sorted({im.fde(site) for site in SITES})
    return [dict(start=a, end=b, sha256=digest(read(im, a, b-a)),
                 sites={hex(x): raw for x, raw in SITES.items() if a <= x < b}) for a,b in owners]


def sources(directory):
    # The earlier generic census intentionally skips TLS. Read all FUNC extents
    # directly and admit type 22 only for the authenticated HELD object.
    index, symbols = {}, {}
    for path in sorted(directory.glob('driver.locks*.rcgu.o')):
        build = Build(path.read_bytes())
        for (name, sec, val), (_, info, _, _, _, size) in zip(
                build.symbols, struct.iter_unpack('<IBBHQQ', build.data['.symtab']), strict=True):
            if not sec:
                continue
            symbols[name] = build, sec, val, size
            if info & 15 == 2 and sec.startswith('.text.') and val == 0 and size == len(build.data[sec]):
                index[name] = build, sec
    return index, symbols


def check_location(im, dest, build, sec):
    loc = im.location(dest, im.relative())
    require(loc == LOC[dest], 'target location')
    _, length, line, col = struct.unpack('<QQII', build.data[sec])
    (pos, kind, add, (_, path, ptr)), = build.operands(sec)
    require((pos, kind) == (0, 1), 'source path')
    name = build.data[path][ptr+add:ptr+add+length].decode()
    if loc[0].startswith('library/'):
        require(name.endswith('/'+loc[0]) and (line, col) == loc[1:], 'std location')
    else:
        file = Path(name)
        require(file.resolve() == (HERE.parents[2] / 'src/node115-base/src' / Path(loc[0]).name),
                'application location')
        token = 'LockId::new' if file.name == 'lazy_mutex.rs' else 'borrow()'
        require(file.read_text().splitlines()[line-1][col-1:].startswith(token), 'source location')
    return dict(location=loc, source=[name,line,col])


def bindings(im, imports, symbols, chosen, a, build, sec, target):
    result = []
    for pos, kind, add, (label, _, _) in build.operands(sec):
        require(add == -4, 'relocation addend')
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if kind == 22 else a + pos + 4 + disp
        item = dict(offset=pos, destination=dest, symbol=label)
        if kind == 22:
            owner, tls, ptr, size = symbols[label]
            require('lock_id4HELD' in label and (ptr,size,disp) == (0,40,-0x1180), 'TLS offset')
            require(tls.startswith('.tdata.') and owner.data[tls] == struct.pack('<5Q',0,0,8,0,0)
                    == read(im, im.named['.tdata']['address'], 40), 'initial TLS')
        elif kind == 4:
            require(label == '_Unwind_Resume' == liner['bucket']['plt_import'](im, dest), 'unwind')
        elif kind == 9:
            if label in ('memcpy', 'bcmp'):
                require(imports.get(dest) == label, 'import')
            else:
                marker, resolved = GOT[dest]
                require(marker in label and im.relative()[dest] == resolved, 'GOT target')
                item['resolved'] = resolved
        elif kind == 2 and 'native5eager7destroy' in label:
            require(label == chosen[dest], 'destructor binding')
        elif kind == 2:
            owner, data, ptr, _ = symbols[label]
            require(ptr == 0 and data.startswith('.data.rel.ro.'), 'data operand')
            if dest in (0x6401198, 0x6401148):
                require(owner.data[data] == read(im, dest, 40) == struct.pack('<5Q',0,8,8,0,0),
                        'Once vtable')
                entries = [(p, k, d, sym) for p,k,d,(sym,_,_) in owner.operands(data)]
                require(entries == [(24,1,0,chosen[0x15d8450]), (32,1,0,chosen[0x15d2ed0])],
                        'Once source methods')
                item['methods'] = [im.relative()[dest + p] for p in (24,32)]
                require(item['methods'] == [0x15d8450,0x15d2ed0], 'Once target methods')
            else:
                item.update(check_location(im, dest, owner, data))
        else:
            raise ValueError('unknown relocation')
        result.append(item)
    return result


EXPECTED_VALIDATION_TXT_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'replay-locks-c', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', 'replay-locks-d', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', 'test lock_id::tests::release_forgets_both_directions_but_keeps_unrelated_pairs ... ok', '     Running tests/lock_tracking.rs (work/foundation-wave20-integrated/test-liner/debug/deps/lock_tracking-01ca6736ed416776)', '', 'running 4 tests', 'test constructor_captures_caller_and_assigns_distinct_identities_to_the_same_name ... ok', 'test recursive_tracking_pushes_a_duplicate_but_skips_reverse_checks ... ok', 'test first_witness_survives_repetition_and_reversals_on_another_thread ... ok', 'test lazy_reentry_releases_unused_payload_and_unwinding_restores_stack ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'Recheck after counter integration', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', '', 'Lock name and hash order integration', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', '', 'Replays after file timestamp integration', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.', '0x154cd10 LockId::is_held 258/299 raw', '0x15d3ff0 LocalKey::with lock identity check 224/244 raw', '0x15d3300 LocalKey::with held stack snapshot 211/243 raw', '0x476a290 LocalKey::with held stack snapshot 211/243 raw', '0x154d330 lock TLS accessor 70/83 raw', '0x4774fa0 lock TLS accessor 71/83 raw', '0x15b6ca0 held stack release 26/30 raw', '0x26a05d0 held stack release 26/30 raw', '0x4780330 held stack release 26/30 raw', '0x4e39190 held stack release 26/30 raw', '0x15d3214 lazy lock initialization 65/77 raw', '0x15d32ae lazy lock initialization 65/77 raw', '0x15d8450 lazy lock initializer shim 180/212 raw', '0x15d2ed0 lazy lock initializer callback 180/212 raw', 'Checked 65 context changes, 14 opcodes, 62 redirects and TLS rewrites.']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    observations = context(im)
    imports = liner['imports'](im)
    index, symbols = sources(directory)
    chosen, rows, rebuilt = {}, [], bytearray()
    for start, (marker, method, dependency) in ROOTS.items():
        end = im.exact_fde(start)[1]
        name, = [n for n, (b,s) in index.items() if marker in n and len(b.data[s]) == end-start]
        chosen[start] = name
        build, sec = index[name]
        code = build.data[sec]
        fields = [dict(offset=p,kind=k,addend=d) for p,k,d,_ in build.operands(sec)]
        for field in fields:
            if field['kind'] == 22:
                field['relaxation'] = 'gottpoff-ie-le'
        target = read(im, start, end-start)
        metrics = compare(code, target, fields)
        require(metrics['relocation_qualified'], f'body {start:#x}')
        rows.append(dict(start=start, end=end, method=method, dependency=dependency, symbol=name,
                         target_body_sha256=digest(target), source_body_sha256=digest(code),
                         source_offset=len(rebuilt), relocations=fields, comparison=metrics))
        rebuilt.extend(code)
    for row in rows:
        a = row['start']
        build, sec = index[row['symbol']]
        target = read(im, a, row['end']-a)
        row['bindings'] = bindings(im, imports, symbols, chosen, a, build, sec, target)
        require(len(row['bindings']) == len(row['relocations']), 'binding count')
    return dict(target_sha256=SHA256, records=rows, context=observations), rebuilt


def check_code(row, code, target):
    result = compare(code, target, row['relocations'])
    require(result['relocation_qualified'], 'opcode')
    for field, link in zip(row['relocations'], row['bindings'], strict=True):
        pos = field['offset']
        disp, = struct.unpack_from('<i', target, pos)
        dest = disp if field['kind'] == 22 else row['start'] + pos + 4 + disp
        require(dest == link['destination'], 'redirect')


def controls(im, records, source):
    im.blob = bytearray(im.blob)
    for address in SITES:
        p = im.offset(address)
        im.blob[p] ^= 1
        try:
            context(im)
        except ValueError as exc:
            require(str(exc) == f'site {address:#x}', 'wrong context failure')
        else:
            raise ValueError('accepted context change')
        finally:
            im.blob[p] ^= 1
    count = 0
    for row in records:
        a = row['start']
        code = source[row['source_offset']:][:row['end']-a]
        target = bytearray(read(im, a, len(code)))
        check_code(row, code, target)
        target[0] ^= 1
        require(not compare(code, target, row['relocations'])['relocation_qualified'], 'opcode')
        target[0] ^= 1
        for field in row['relocations']:
            pos = field['offset']
            target[pos] ^= 1
            require(compare(code, target, row['relocations'])['relocation_qualified'], 'displacement mask')
            try:
                check_code(row, code, target)
            except ValueError as exc:
                require(str(exc) == 'redirect', 'unexpected failure')
            else:
                raise ValueError('accepted redirect')
            target[pos] ^= 1
            count += 1
            if field['kind'] == 22:
                target[pos-2] ^= 1
                try:
                    compare(code, target, row['relocations'])
                except ValueError as exc:
                    require('Relaxation bytes' in str(exc), 'TLS control')
                else:
                    raise ValueError('accepted wrong TLS opcode')
                target[pos-2] ^= 1
    print(f'Checked {len(SITES)} context changes, {len(records)} opcodes, {count} redirects and TLS rewrites.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    image = load_image()
    doc, data = verify(image, args.directory)
    for record in doc['records']:
        metrics = record['comparison']
        print(f"{record['start']:#x} {record['method']} {metrics['raw_equal_bytes']}/{metrics['bytes']} raw")
    controls(image, doc['records'], data)
    for filename, content in [('records.json', json.dumps(doc, indent=2)+'\n'), ('rebuilt.hex', data.hex()+'\n')]:
        if args.save:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f'changed {filename}')
