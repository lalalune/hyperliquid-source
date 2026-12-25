#!/usr/bin/env python3
"""RE-002 #11389 item 4: binary witnesses for vendored-crate cargo features in node #115.

Static reading of artifacts/node/115/hl-node only; the binary is never executed.
Extends RE-002-i11389-feature-witnesses to decide clap 2.34.0 (vec_map, wrap_help, yaml),
rocksdb 0.21.0 compression codecs (snappy, zlib, bzip2, lz4, zstd), tokio 1.53.1 core modules
(rt, rt-multi-thread, net, time, process, signal, io-util, sync), blake3 1.7.0 (pure),
const-hex 1.14.0/1.14.1 (force-generic), hyper 0.14.x (http1, http2, server), and
axum 0.6.20 (json, tokio). MIT licensed.
"""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sections(data):
    """Parse ELF64 little-endian section headers without external ELF libraries."""
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('not a 64-bit little-endian ELF')
    e_shoff, = struct.unpack_from('<Q', data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    raw = []
    for i in range(e_shnum):
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            '<IIQQQQ', data, e_shoff + i * e_shentsize
        )
        raw.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))
    str_off, str_sz = raw[e_shstrndx][4], raw[e_shstrndx][5]
    shstr = data[str_off:str_off + str_sz]
    out = []
    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in raw:
        end = shstr.index(0, sh_name)
        out.append({
            'name': shstr[sh_name:end].decode('ascii', 'replace'),
            'type': sh_type,
            'flags': sh_flags,
            'addr': sh_addr,
            'offset': sh_offset,
            'size': sh_size,
        })
    return out


def load_elf(path=ELF):
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA:
        raise ValueError(f'node #115 SHA-256 mismatch: {digest} != {SHA}')
    return data, parse_segments(data)


def parse_segments(data):
    e_phoff, = struct.unpack_from('<Q', data, 32)
    e_phentsize, e_phnum = struct.unpack_from('<HH', data, 54)
    segs = []
    for i in range(e_phnum):
        p_type, _flags, p_off, p_vaddr, _paddr, p_filesz = struct.unpack_from(
            '<IIQQQQ', data, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            segs.append((p_vaddr, p_vaddr + p_filesz, p_off))
    return segs


def va_to_off(segs, va):
    for lo, hi, off in segs:
        if lo <= va < hi:
            return off + (va - lo)
    raise ValueError(f'virtual address {va:#x} not mapped in PT_LOAD')


def disasm(data, segs, start, end):
    fo = va_to_off(segs, start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(ins.address, ins.mnemonic, ins.op_str) for ins in md.disasm(data[fo:fo + (end - start)], start)]


def has_seq(code, want):
    text = [f'{m} {o}'.strip() for _a, m, o in code]
    return any(text[i:i + len(want)] == want for i in range(len(text) - len(want) + 1))


def load_rela_dyn(data, secs_list):
    rel_map = {}
    imp_map = {}
    dynsym = [s for s in secs_list if s['name'] == '.dynsym'][0]
    dynstr = [s for s in secs_list if s['name'] == '.dynstr'][0]
    strtab = data[dynstr['offset']:dynstr['offset'] + dynstr['size']]
    rela = [s for s in secs_list if s['name'] == '.rela.dyn'][0]
    blob = data[rela['offset']:rela['offset'] + rela['size']]
    for i in range(0, len(blob), 24):
        off, info, add = struct.unpack_from('<QQq', blob, i)
        rtype = info & 0xffffffff
        sym = info >> 32
        if rtype == 8:
            rel_map[off] = add
        elif sym:
            st_name, = struct.unpack_from('<I', data, dynsym['offset'] + sym * 24)
            end = strtab.index(0, st_name)
            imp_map[off] = strtab[st_name:end].decode('ascii', 'replace')
    return rel_map, imp_map


def vendor_locations(data, segs, rel_map):
    """Collect z_vendor/<crate>/... panic Location paths referenced by R_X86_64_RELATIVE."""
    found = {}
    for ea, ptr in rel_map.items():
        try:
            eao = va_to_off(segs, ea + 8)
            ln, = struct.unpack_from('<Q', data, eao)
            if not (10 < ln < 240):
                continue
            po = va_to_off(segs, ptr)
        except ValueError:
            continue
        raw = data[po:po + ln]
        if b'/z_vendor/' in raw and raw.endswith(b'.rs'):
            relp = raw.decode('ascii', 'replace').split('/z_vendor/', 1)[1]
            found.setdefault(relp, []).append(ea)
    return found


def check_clap_vec_map(data, segs):
    """0x2e00b30 frees VecMap<PosBuilder> contiguous 0x1b0-byte buckets; called at 0x2e10c5c/0x2e10e02."""
    normal = disasm(data, segs, 0x2e00b44, 0x2e00b58)
    unwind = disasm(data, segs, 0x2e00b71, 0x2e00b84)
    want_drop = [
        'mov rdi, qword ptr [rbx + 8]',
        'imul rsi, rax, 0x1b0',
        'xor edx, edx',
    ]
    if not has_seq(normal, want_drop) or not has_seq(unwind, want_drop):
        raise ValueError('0x2e00b30 missing VecMap<PosBuilder> 0x1b0-byte contiguous stride free')
    call_sites = []
    for site in (0x2e10c5c, 0x2e10e02):
        fo = va_to_off(segs, site)
        if data[fo] != 0xe8:
            raise ValueError(f'expected E8 call at {site:#x}')
        disp, = struct.unpack_from('<i', data, fo + 1)
        dst = site + 5 + disp
        if dst != 0x2e00b30:
            raise ValueError(f'call at {site:#x} targets {dst:#x}, expected 0x2e00b30')
        call_sites.append(f'{site:#x}')
    return (
        'clap 2.34.0',
        'vec_map',
        'on',
        f'0x2e00b30 drop_in_place<vec_map::VecMap<clap::args::arg_builder::positional::PosBuilder>> '
        f'frees contiguous stride 0x1b0 (imul rsi, rax, 0x1b0) and is called directly from '
        f'{", ".join(call_sites)} (without feature vec_map, clap 2.34.0 aliases VecMap to BTreeMap)',
    )


def check_clap_wrap_help(data, segs, secs_list, imp_map):
    """Help::_write_parser_help 0x16462d0 clamps width against constant 0x78 (120); no clap ioctl calls."""
    code = disasm(data, segs, 0x1646385, 0x16463aa)
    want = [
        'mov rdx, qword ptr [rbx + 0x18]',
        'cmp rdx, 0x78',
        'mov ecx, 0x78',
        'cmovb rcx, rdx',
        'mov esi, 0x78',
        'test rdx, rdx',
        'cmove rcx, rsi',
        'cmp byte ptr [rbx + 0x10], 0',
        'cmove rcx, rsi',
    ]
    if not has_seq(code, want):
        raise ValueError('0x1646385 missing constant-120 (0x78) term_width clamp')
    ioctl_slots = [va for va, name in imp_map.items() if name == 'ioctl']
    if ioctl_slots != [0x64e89d8]:
        raise ValueError(f'unexpected ioctl GOT slots: {[hex(x) for x in ioctl_slots]}')
    text = [s for s in secs_list if s['name'] == '.text'][0]
    tva, toff, tsz = text['addr'], text['offset'], text['size']
    # Verify zero FF 15 RIP-relative calls to ioctl inside clap's help/parser code range 0x1636000..0x166b000
    clap_lo, clap_hi = 0x1636000, 0x166b000
    cstart = toff + (clap_lo - tva)
    cend = toff + (clap_hi - tva)
    chunk = data[cstart:cend]
    for i in range(len(chunk) - 6):
        if chunk[i] == 0xff and chunk[i + 1] == 0x15:
            disp, = struct.unpack_from('<i', chunk, i + 2)
            if clap_lo + i + 6 + disp == 0x64e89d8:
                raise ValueError(f'unexpected ioctl GOT call in clap range at {clap_lo + i:#x}')
    if data.count(b'term_size') != 0:
        raise ValueError('unexpected term_size string in node #115')
    return (
        'clap 2.34.0',
        'wrap_help',
        'off',
        'Help::_write_parser_help 0x16462d0 (+0xb5..+0xda) clamps term_width directly to 0x78 (120) '
        'via cmp rdx,0x78 / mov ecx,0x78 / cmovb / cmove; 0 calls to GOT ioctl 0x64e89d8 in clap '
        '0x1636000..0x166b000 and term_size string x0 (wrap_help calls term_size::dimensions_stdout via ioctl)',
    )


def check_clap_yaml(data):
    hits = {k.decode(): data.count(k) for k in (b'yaml_rust', b'YamlLoader', b'from_yaml')}
    if any(hits.values()):
        raise ValueError(f'unexpected yaml witness: {hits}')
    return (
        'clap 2.34.0',
        'yaml',
        'off (inference)',
        'strings yaml_rust x0, YamlLoader x0, from_yaml x0 (absence-only inference; yaml feature adds yaml-rust)',
    )


def check_rocksdb_compressions(data, segs):
    """rocksdb::CheckCompressionSupported 0x5d8dcc0 accepts enums 0..5, 7, 0x40 and rejects only 6 (Xpress)."""
    head = disasm(data, segs, 0x5d8dd00, 0x5d8dd1a)
    want_head = [
        'movzx eax, byte ptr [rdx + rbx]',
        'cmp al, 7',
        'je 0x5d8de20',
        'ja 0x5d8ded0',
        'cmp al, 6',
        'jne 0x5d8de38',
    ]
    if not has_seq(head, want_head):
        raise ValueError('0x5d8dd00 CheckCompressionSupported switch sequence mismatch')
    zstd_arm = disasm(data, segs, 0x5d8de20, 0x5d8de4b)
    if not has_seq(zstd_arm, ['call 0x620dd50', 'cmp eax, 0x31f']):
        raise ValueError('0x5d8de20 missing ZSTD_versionNumber >= 0x31f check')
    hi_arm = disasm(data, segs, 0x5d8ded0, 0x5d8dee5)
    if not has_seq(hi_arm, ['cmp al, 0x40', 'jne 0x5d8dd1a']):
        raise ValueError('0x5d8ded0 missing kZSTDNotFinalCompression (0x40) check')
    err_va = 0x5d8dd8e - 0x5427f96
    err_off = va_to_off(segs, err_va)
    err_txt = data[err_off:err_off + 31]
    if err_txt != b' is not linked with the binary.':
        raise ValueError(f'unexpected CheckCompressionSupported message at {err_va:#x}: {err_txt!r}')
    rows = []
    for feat, code_id, enum_name in [
        ('snappy', 1, 'kSnappyCompression'),
        ('zlib', 2, 'kZlibCompression'),
        ('bzip2', 3, 'kBZip2Compression'),
        ('lz4', '4/5', 'kLZ4Compression/kLZ4HCCompression'),
    ]:
        rows.append((
            'rocksdb 0.21.0',
            feat,
            'on',
            f'rocksdb::CheckCompressionSupported 0x5d8dcc0 (+0x40..+0x54) accepts enum {code_id} ({enum_name}) '
            f'via cmp al,6 / jne 0x5d8de38 loop-continue; only enum 6 (kXpressCompression) falls through to '
            f'0x{err_va:x} " is not linked with the binary."',
        ))
    rows.append((
        'rocksdb 0.21.0',
        'zstd',
        'on',
        f'rocksdb::CheckCompressionSupported 0x5d8dcc0 branches cmp al,7 / je 0x5d8de20 '
        f'(calls ZSTD_versionNumber 0x620dd50, cmp eax,0x31f) and cmp al,0x40 (kZSTDNotFinalCompression) '
        f'instead of 0x{err_va:x} " is not linked with the binary."',
    ))
    return rows


def check_location_feature(locs, crate, feature, state, required_paths, note):
    matched = []
    for p in required_paths:
        eas = locs.get(p)
        if not eas:
            raise ValueError(f'missing .rela.dyn Location {p} for {crate} {feature}')
        matched.append(f'{p}@{eas[0]:#x}')
    return (crate, feature, state, f'.rela.dyn R_X86_64_RELATIVE Location(s) {", ".join(matched)} ({note})')


def check_const_hex_simd(data, segs):
    code = disasm(data, segs, 0x167ac00, 0x167ac30)
    mnems = [m for _a, m, _o in code]
    if mnems.count('vpbroadcastw') < 3:
        raise ValueError(f'0x167ac00 missing AVX2 vpbroadcastw sequence: {mnems}')
    return (
        'const-hex 1.14.0/1.14.1',
        'force-generic',
        'off',
        'const_hex::arch::x86::decode_avx2 0x167ac00 executes 3x AVX2 vpbroadcastw ymm0..2 '
        '(x86 SIMD module is compiled out under cfg(feature="force-generic"))',
    )


def evaluate(data, segs):
    secs_list = sections(data)
    rel_map, imp_map = load_rela_dyn(data, secs_list)
    locs = vendor_locations(data, segs, rel_map)
    rows = [
        check_clap_vec_map(data, segs),
        check_clap_wrap_help(data, segs, secs_list, imp_map),
        check_clap_yaml(data),
    ]
    rows.extend(check_rocksdb_compressions(data, segs))
    for feat, paths, note in [
        ('rt', ['tokio/src/runtime/scheduler/current_thread/mod.rs', 'tokio/src/runtime/builder.rs'],
         'current_thread runtime module gated by feature rt'),
        ('rt-multi-thread', ['tokio/src/runtime/scheduler/multi_thread/worker.rs', 'tokio/src/runtime/context/runtime_mt.rs'],
         'multi_thread scheduler gated by feature rt-multi-thread'),
        ('net', ['tokio/src/net/tcp/listener.rs', 'tokio/src/net/tcp/stream.rs'],
         'TCP network module gated by feature net'),
        ('time', ['tokio/src/time/sleep.rs', 'tokio/src/runtime/time/wheel/mod.rs'],
         'timer wheel and sleep gated by feature time'),
        ('process', ['tokio/src/process/unix/orphan.rs'],
         'unix process module gated by feature process'),
        ('signal', ['tokio/src/signal/unix.rs', 'tokio/src/runtime/signal/mod.rs'],
         'unix signal driver gated by feature signal'),
        ('io-util', ['tokio/src/io/util/write_all.rs'],
         'AsyncWriteExt::write_all gated by feature io-util'),
        ('sync', ['tokio/src/sync/batch_semaphore.rs', 'tokio/src/sync/broadcast.rs', 'tokio/src/sync/oneshot.rs'],
         'sync primitives gated by feature sync'),
    ]:
        rows.append(check_location_feature(locs, 'tokio 1.53.1', feat, 'on', paths, note))
    rows.append(check_location_feature(
        locs,
        'blake3 1.7.0',
        'pure',
        'off',
        [
            'blake3/src/ffi_sse2.rs',
            'blake3/src/ffi_sse41.rs',
            'blake3/src/ffi_avx2.rs',
            'blake3/src/ffi_avx512.rs',
        ],
        'C/asm SIMD FFI modules disabled when feature pure is on',
    ))
    rows.append(check_const_hex_simd(data, segs))
    for feat, paths, note in [
        ('http1', ['hyper/src/proto/h1/conn.rs', 'hyper/src/proto/h1/encode.rs'], 'HTTP/1 protocol gated by feature http1'),
        ('http2', ['hyper/src/proto/h2/mod.rs', 'hyper/src/proto/h2/server.rs'], 'HTTP/2 protocol gated by feature http2'),
        ('server', ['hyper/src/server/conn.rs', 'hyper/src/server/tcp.rs'], 'HTTP server module gated by feature server'),
    ]:
        rows.append(check_location_feature(locs, 'hyper 0.14.x', feat, 'on', paths, note))
    for feat, paths, note in [
        ('json', ['axum/src/json.rs'], 'Json extractor/response gated by feature json'),
        ('tokio', ['axum/src/extract/connect_info.rs'], 'ConnectInfo module gated by feature tokio'),
    ]:
        rows.append(check_location_feature(locs, 'axum 0.6.20', feat, 'on', paths, note))
    return rows


def format_tsv(rows):
    lines = ['crate\tfeature\tstate\twitness']
    for r in rows:
        lines.append('\t'.join(r))
    return '\n'.join(lines) + '\n'


def run_controls(data, segs):
    """Negative controls: mutating witnessed bytes must make the matching check fail."""
    secs_list = sections(data)
    _rel, imp_map = load_rela_dyn(data, secs_list)

    def patched(va, xor_val=1):
        buf = bytearray(data)
        buf[va_to_off(segs, va)] ^= xor_val
        return bytes(buf)

    controls = [
        ('clap vec_map stride tamper (0x2e00b48)', lambda: check_clap_vec_map(patched(0x2e00b48), segs)),
        ('clap wrap_help 0x78 imm tamper (0x164638c)', lambda: check_clap_wrap_help(patched(0x164638c), segs, secs_list, imp_map)),
        ('rocksdb CheckCompressionSupported cmp al,6 tamper (0x5d8dd13)', lambda: check_rocksdb_compressions(patched(0x5d8dd13), segs)),
        ('const-hex decode_avx2 vpbroadcastw tamper (0x167ac11)', lambda: check_const_hex_simd(patched(0x167ac11), segs)),
    ]
    for label, fn in controls:
        try:
            fn()
        except ValueError as exc:
            print(f'control rejected: {label} -> {exc}')
        else:
            raise AssertionError(f'negative control unexpectedly passed: {label}')


def main():
    args = set(sys.argv[1:])
    unknown = args - {'--check', '--controls'}
    if unknown:
        raise SystemExit(f'usage: {sys.argv[0]} [--check] [--controls]')
    data, segs = load_elf()
    rows = evaluate(data, segs)
    tsv = format_tsv(rows)
    out = HERE / 'features.tsv'
    if '--check' in args:
        existing = out.read_text(encoding='utf-8')
        if existing != tsv:
            raise SystemExit('features.tsv differs from node #115 ELF reproduction')
        print(f'OK: {len(rows)} feature witnesses reproduced from {SHA}')
    else:
        out.write_text(tsv, encoding='utf-8', newline='\n')
        print(f'WROTE {out} ({len(rows)} feature witnesses) from {SHA}')
    if '--controls' in args:
        run_controls(data, segs)


if __name__ == '__main__':
    main()
