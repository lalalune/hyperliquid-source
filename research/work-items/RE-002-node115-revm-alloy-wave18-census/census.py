#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO revm 41.0.0 / alloy-trie 0.9.5 / alloy-consensus / precompile FDEs against node115.

Every admitted window is strictly dependency-tagged ONLY (`component: "evm"`, zero first-party credit)
and satisfies ALL airtight ELF gates:
  1. Unmodified crates.io dependencies (`licenses.json`), `#![forbid(unsafe_code)]`,
     `--offline --locked`, zero `drop_in_place` glue, zero harness tokens.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 64 bytes, unmasked bytes >= 48, relocation-masked bytes * 2 <= length,
     and 100% strict relocation-qualified via `tools/byte_progress.compare` (zero relaxations).
  3. PIE `.rela.dyn` `.data.rel.ro` `core::panic::Location` ELF gate:
     ZERO first-party Hyperliquid path leakage (`/home/ubuntu/hl/` outside `z_vendor/`).
  4. Zero overlap internally, against live `research/byte-windows.json` (self-skipping
     `node115-revm-w18-`), against all committed sibling packets, and against staged Wave-18 Part 1.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate hyperliquid-source repository root')


ROOT = find_repo_root(HERE)
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-revm-w18-'
HARNESS_DIR = 'harness'
BIN_PREFIX = 'hl_node115_revm_w18_bin'
LIB_PREFIX = 'revm_w18_lib'
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48

# Exact crate prefix -> (dependency_tag, crate_name)
CRATE_RULES = [
    ('revm_interpreter', ('vendored-crates:revm-interpreter', 'revm-interpreter')),
    ('revm_precompile', ('vendored-crates:revm-precompile', 'revm-precompile')),
    ('revm_handler', ('vendored-crates:revm-handler', 'revm-handler')),
    ('revm_context_interface', ('vendored-crates:revm-context-interface', 'revm-context-interface')),
    ('revm_context', ('vendored-crates:revm-context', 'revm-context')),
    ('revm_bytecode', ('vendored-crates:revm-bytecode', 'revm-bytecode')),
    ('revm_database_interface', ('vendored-crates:revm-database-interface', 'revm-database-interface')),
    ('revm_database', ('vendored-crates:revm-database', 'revm-database')),
    ('revm_inspector', ('vendored-crates:revm-inspector', 'revm-inspector')),
    ('revm_primitives', ('vendored-crates:revm-primitives', 'revm-primitives')),
    ('revm_state', ('vendored-crates:revm-state', 'revm-state')),
    ('revm', ('vendored-crates:revm', 'revm')),
    ('alloy_trie', ('vendored-crates:alloy-trie', 'alloy-trie')),
    ('alloy_rlp', ('vendored-crates:alloy-rlp', 'alloy-rlp')),
    ('alloy_consensus', ('vendored-crates:alloy-consensus', 'alloy-consensus')),
    ('alloy_primitives', ('vendored-crates:alloy-primitives', 'alloy-primitives')),
    ('alloy_eips', ('vendored-crates:alloy-eips', 'alloy-eips')),
    ('alloy_eip2930', ('vendored-crates:alloy-eip2930', 'alloy-eip2930')),
    ('alloy_eip7702', ('vendored-crates:alloy-eip7702', 'alloy-eip7702')),
    ('alloy_serde', ('vendored-crates:alloy-serde', 'alloy-serde')),
    ('nybbles', ('vendored-crates:nybbles', 'nybbles')),
    ('ruint', ('vendored-crates:ruint', 'ruint')),
    ('keccak_asm', ('vendored-crates:keccak-asm', 'keccak-asm')),
    ('ark_bn254', ('vendored-crates:ark-bn254', 'ark-bn254')),
    ('ark_bls12_381', ('vendored-crates:ark-bls12-381', 'ark-bls12-381')),
    ('ark_ec', ('vendored-crates:ark-ec', 'ark-ec')),
    ('ark_ff', ('vendored-crates:ark-ff', 'ark-ff')),
    ('ark_serialize', ('vendored-crates:ark-serialize', 'ark-serialize')),
    ('aurora_engine_modexp', ('vendored-crates:aurora-engine-modexp', 'aurora-engine-modexp')),
    ('blst', ('vendored-crates:blst', 'blst')),
    ('c_kzg', ('vendored-crates:c-kzg', 'c-kzg')),
    ('secp256k1', ('vendored-crates:secp256k1', 'secp256k1')),
    ('k256', ('vendored-crates:k256', 'k256')),
    ('p256', ('vendored-crates:p256', 'p256')),
    ('ecdsa', ('vendored-crates:ecdsa', 'ecdsa')),
    ('elliptic_curve', ('vendored-crates:elliptic-curve', 'elliptic-curve')),
    ('primeorder', ('vendored-crates:primeorder', 'primeorder')),
    ('rfc6979', ('vendored-crates:rfc6979', 'rfc6979')),
    ('crypto_bigint', ('vendored-crates:crypto-bigint', 'crypto-bigint')),
    ('sha2', ('vendored-crates:sha2', 'sha2')),
    ('ripemd', ('vendored-crates:ripemd', 'ripemd')),
    ('digest', ('vendored-crates:digest', 'digest')),
    ('block_buffer', ('vendored-crates:block-buffer', 'block-buffer')),
    ('hmac', ('vendored-crates:hmac', 'hmac')),
    ('tiny_keccak', ('vendored-crates:tiny-keccak', 'tiny-keccak')),
    ('num_bigint', ('vendored-crates:num-bigint', 'num-bigint')),
    ('num_integer', ('vendored-crates:num-integer', 'num-integer')),
    ('bytes', ('vendored-crates:bytes', 'bytes')),
    ('smallvec', ('vendored-crates:smallvec', 'smallvec')),
    ('hashbrown', ('vendored-crates:hashbrown', 'hashbrown')),
    ('serde_json', ('vendored-crates:serde_json', 'serde_json')),
    ('serde_core', ('vendored-crates:serde_core', 'serde_core')),
    ('serde', ('vendored-crates:serde_core', 'serde')),
    ('core', ('rust-core', 'core')),
    ('alloc', ('rust-alloc', 'alloc')),
    ('std', ('rust-std', 'std')),
]

NATIVE_PREFIXES = (
    ('blst_', ('native-libraries', 'blst')),
    ('sha256_block_data_order', ('native-libraries', 'blst')),
    ('c_kzg_', ('native-libraries', 'c-kzg')),
    ('verify_kzg_proof', ('native-libraries', 'c-kzg')),
    ('secp256k1_', ('native-libraries', 'secp256k1-sys')),
    ('rustsecp256k1_', ('native-libraries', 'secp256k1-sys')),
    ('KeccakF1600', ('native-libraries', 'keccak-asm')),
    ('KeccakP1600', ('native-libraries', 'keccak-asm')),
)

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if 'drop_in_place' in sym or 'hl_node115' in sym:
        return None
    if sym.startswith('_ZN'):
        # Extract leading crate identifier from Rust legacy mangling
        m = re.match(r'^_ZN(?:\d+_\$LT\$(?:\$RF\$(?:mut\$u20\$)?)?)?(\d+)([A-Za-z_][A-Za-z0-9_]*)', sym)
        if m:
            nlen = int(m.group(1))
            ident = m.group(2)[:nlen]
            for pref, info in CRATE_RULES:
                if ident == pref:
                    return info
        # Also handle trait impls like _ZN98_$LT$revm_interpreter..Foo$u20$as$u20$...
        m2 = re.match(r'^_ZN\d+_\$LT\$(?:\$RF\$(?:mut\$u20\$)?)?([a-z][a-z0-9_]*)\.\.', sym)
        if m2:
            ident = m2.group(1)
            for pref, info in CRATE_RULES:
                if ident == pref:
                    return info
        return None
    if sym.startswith('_R'):
        # Rust v0 mangling: _RN...C<len><hash>_<crate>
        for pref, info in CRATE_RULES:
            if f'_{pref}' in sym[:80]:
                return info
        return None
    for npref, info in NATIVE_PREFIXES:
        if sym.startswith(npref):
            return info
    return None


def iter_ar_members(ar_bytes: bytes):
    if not ar_bytes.startswith(b'!<arch>\n'):
        return
    pos = 8
    strtab = b''
    while pos + 60 <= len(ar_bytes):
        hdr = ar_bytes[pos:pos + 60]
        pos += 60
        name_raw = hdr[:16].decode('ascii', 'replace').strip()
        try:
            sz = int(hdr[48:58].decode('ascii').strip())
        except ValueError:
            break
        body = ar_bytes[pos:pos + sz]
        pos += sz + (sz & 1)
        if name_raw == '//':
            strtab = body
            continue
        if name_raw in ('/', '/SYM64/'):
            continue
        if name_raw.startswith('/'):
            off = int(name_raw[1:])
            end = strtab.find(b'/\n', off)
            if end < 0:
                end = strtab.find(b'\n', off)
            name = strtab[off:end].decode('ascii', 'replace') if end > off else name_raw
        else:
            name = name_raw.rstrip('/')
        if name.endswith('.o') and body[:4] == b'\x7fELF':
            yield name, body


def object_functions_xindex(obj: bytes):
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    if e_shstrndx == 0xffff:
        e_shstrndx = sh0[6]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab_idx = next((i for i, s in enumerate(shs) if s[1] == 2), None)
    if symtab_idx is None:
        return
    sym_sh = shs[symtab_idx]
    str_sh = shs[sym_sh[6]]
    shndx_arr = None
    for s in shs:
        if s[1] == 18:
            cnt = s[5] // 4
            shndx_arr = struct.unpack_from(f'<{cnt}I', obj, s[4])
            break
    rela_by_sec = {}
    for s in shs:
        if s[1] == 4:
            rela_by_sec[s[7]] = s
    # Support both -ffunction-sections (st_value==0, st_size==sec_size) AND multi-func .text C/asm .o files
    sec_funcs = {}
    nsyms = sym_sh[5] // 24
    for idx in range(nsyms):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec_i = shndx_arr[idx] if st_shndx == 0xffff and shndx_arr is not None else st_shndx
        if sec_i == 0 or sec_i >= e_shnum:
            continue
        sh = shs[sec_i]
        if (sh[2] & 0x4) == 0 or st_value + st_size > sh[5]:
            continue
        off = str_sh[4] + st_name
        name = obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace')
        sec_funcs.setdefault((sec_i, st_value, st_size), []).append(name)

    for (sec_i, st_val, st_sz), names in sec_funcs.items():
        sh = shs[sec_i]
        body = obj[sh[4] + st_val:sh[4] + st_val + st_sz]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                if st_val <= r_off < st_val + st_sz:
                    rels.append((r_off - st_val, r_info & 0xffffffff, r_add))
        yield names, body, rels


def load_node115_elf(data: bytes):
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    datarelro = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    rel_map = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, rel_map, fdes, fde_by_start


def read_panic_location(data: bytes, rodata: dict, datarelro: dict, rel_map: dict, loc_va: int):
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    if not (dr_va <= loc_va and loc_va + 24 <= dr_end):
        return None
    str_va = rel_map.get(loc_va)
    if str_va is None or not (ro_va <= str_va < ro_end):
        return None
    _, flen, line, col = struct.unpack_from('<QQII', data, dr_off + (loc_va - dr_va))
    if not (4 <= flen <= 256) or not (1 <= line <= 50000) or not (1 <= col <= 500):
        return None
    if str_va + flen > ro_end:
        return None
    raw = data[ro_off + (str_va - ro_va):ro_off + (str_va - ro_va) + flen]
    try:
        path = raw.decode('ascii')
    except UnicodeDecodeError:
        return None
    if not path.endswith('.rs'):
        return None
    return (path, line, col)


def is_first_party_location(path: str) -> bool:
    return '/home/ubuntu/hl/' in path and 'z_vendor/' not in path


def audit_locations(data: bytes, text: dict, rodata: dict, datarelro: dict, rel_map: dict,
                    start: int, relocations: list):
    t_va, t_off = text['address'], text['offset']
    locs = set()
    for r in relocations:
        if r['type'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            tgt = start + r['offset'] + disp - r['addend']
            loc = read_panic_location(data, rodata, datarelro, rel_map, tgt)
            if loc is not None:
                if is_first_party_location(loc[0]):
                    return None
                locs.add(f'{loc[0]}:{loc[1]}')
    return sorted(locs)


def repeats_own_window(row, mine, registered):
    """A peer row that only repeats one of this census's registered windows.

    Both cases need this census's window and its registry row at exactly the
    row's extent under the same id, and a stated target digest must equal the
    registered one. A row with that id naming this census's compiled body as
    its unlinked input only places relocations in the same body. A row without
    an id that compiled to the very same body is an identical rebuild. Neither
    claims another range; any other row at the extent still counts.
    """
    if mine is None or registered is None or registered['id'] != mine['id']:
        return False
    target = registered['target_body_sha256']
    # The short names are those of RE-011-i3918-block-wire-clones-115; when a
    # row states both spellings they must agree, not silently prefer one.
    stated = {row[k] for k in ('target_body_sha256', 'target_sha') if k in row}
    if len(stated) > 1 or (stated and stated != {target}):
        return False
    body = mine['source_body_sha256']
    if 'id' in row:
        return row['id'] == mine['id'] and row.get('unlinked_sha256') == body
    stated = {row[k] for k in ('source_body_sha256', 'source_sha') if k in row}
    return stated == {body}


def follows_own_window(row, mine, registered):
    """A later packet's row about one of this census's registered windows.

    Packets that place relocations or read these bodies again list the window
    under its id, or without one, at exactly its extent. It must state the
    registered target digest or carry the registered or target body as hex.
    Any other row is a claim of its own and still counts.
    """
    if mine is None or registered is None or registered['id'] != mine['id']:
        return False
    if row.get('id', mine['id']) != mine['id']:
        return False
    target = registered['target_body_sha256']
    stated = {row[k] for k in ('target_body_sha256', 'target_sha') if k in row}
    if stated:
        return stated == {target}
    try:
        body = bytes.fromhex(row['placed_hex'])
    except (KeyError, TypeError, ValueError):
        return False
    return sha(body) in (target, registered['source']['body_sha256'])


def repeats_own_hex_rebuild(row, mine, registered):
    """An id-less peer row carrying both bodies as hex (RE-001 latency buckets).

    It repeats this census's window only when the hex source hashes to this
    census's compiled body and the hex target to the registered #115 body,
    both at exactly the registered extent under this census's id.
    """
    if mine is None or registered is None or registered['id'] != mine['id'] or 'id' in row:
        return False
    try:
        source = bytes.fromhex(row['source'])
        target = bytes.fromhex(row['target'])
    except (KeyError, TypeError, ValueError):
        return False
    n = registered['end'] - registered['start']
    return (len(source) == len(target) == n
            and sha(source) == mine['source_body_sha256']
            and sha(target) == registered['target_body_sha256'])


DECODER_AUDIT = 'research/work-items/RE-005-node115-reuse-callee-audit/first-decoder-record.json'


def archived_decoder_repeats(snapshot, mine, registered, pins):
    """Resolve the three source-1296 references in the frozen RE-010 comparison."""
    if sha(snapshot) != '30b445bf23d8cb93bae9291111affe0a0fc19bf28b2af3e3defd7e5d142e94ba':
        return set()
    doc = json.loads(snapshot)
    source = doc['sources'][1296]
    # The replacement decoder pack retains the original a39a24faf9 pack as a prefix.
    decoder = 'research/work-items/RE-010-alt-action-deserializers/bodies.bin'
    vendor = 'research/work-items/RE-002-i3929-vendor-peer-relocations/'
    packet = 'research/work-items/' + HERE.name + '/'
    files = {}
    for name in (decoder, packet + 'bodies.bin', packet + 'census.json',
                 vendor + 'placed.bin', vendor + 'comparison.json'):
        if name not in pins or not (ROOT / name).is_file():
            return set()
        files[name] = (ROOT / name).read_bytes()
        if sha(files[name]) != pins[name]:
            return set()
    original = files[decoder][:1452405]
    if sha(original) != '29adbdb9d0015a0ce9248fa7f0fb4a693ef7878b96731f123d6e09381897a2b4':
        return set()
    report = json.loads(files[vendor + 'comparison.json'])
    if doc['target_sha256'] != TARGET_SHA256 or report['target_sha256'] != TARGET_SHA256:
        return set()
    indices = {w['id']: i for i, w in enumerate(json.loads(files[packet + 'census.json'])['windows'])}
    repeats = set()
    for row in doc['records']:
        if row['source'] != 1296:
            continue
        key = row['start'], row['end']
        own, live = mine.get(key), registered.get(key)
        if not repeats_own_window(source, own, live):
            continue
        if any((r['start'], r['end']) != key for r in (own, live)):
            continue
        prior = live.get('prior_candidate', {})
        if any(prior.get(k) != live.get(k) for k in ('id', 'start', 'end', 'target_body_sha256')):
            continue
        if (any(r.get('target') != 'node115' or r.get('component') != 'evm' for r in (prior, live))
                or prior.get('evidence') != packet + 'census.json'
                or prior.get('relocations') != dict(path=packet + 'census.json',
                                                    pointer=['windows', indices.get(own['id']), 'relocations'])
                or live.get('evidence') != vendor + 'comparison.json'):
            continue
        off, n = own['source_body_offset'], key[1] - key[0]
        body = files[packet + 'bodies.bin'][off:off+n]
        rels = [dict(offset=r['offset'], width=r['width'], kind=r['type'], addend=r['addend'])
                for r in own['relocations']]
        start = source['source_offset']
        if (prior.get('source') != dict(path=packet + 'bodies.bin', encoding='binary', offset=off,
                                       body_sha256=own['source_body_sha256'])
                or sha(body) != source['source_body_sha256'] or body != original[start:start+n]
                or rels != source['relocations']):
            continue
        for i, placed in enumerate(report['records']):
            if (placed['start'], placed['end']) != key or not repeats_own_window(placed, own, live):
                continue
            pos = placed['source_offset']
            digest = sha(files[vendor + 'placed.bin'][pos:pos+n])
            if (digest == placed['source_body_sha256'] and
                    live.get('source') == dict(path=vendor + 'placed.bin', encoding='binary',
                                              offset=pos, length=n, body_sha256=digest) and
                    live.get('relocations') == dict(path=vendor + 'comparison.json',
                                                   pointer=['records', i, 'relocations'])):
                repeats.add(key)
    return repeats


# These exports supply no new compiler bytes. A revised file must be reviewed
# again before its records can be distinguished from competing comparisons.
OWNERS = 'research/work-items/RE-002-node115-library-owner-corrections/corrections.json'
RPC = 'research/work-items/RE-011-i3922-evm-rpc-ownership-hash-error-data/observations.json'
ANCHOR_SUBSET = 'research/work-items/RE-001-i11362-w12n17-signed-dispatch/anchor-subset.json'
TRIE_ANCHORS = 'research/work-items/RE-002-node115-tokio-alloy-trie-proofs/anchors.json'
METADATA = {
    ANCHOR_SUBSET: '22cbab1cf2b6456f7e777a871bcde41cb1d850dbbbc3f8f8c1d6bea6db81b6e2',
    OWNERS: '2a14b0d92ef4b5ae72c56ed46c67253a73266bf13a1e10dbbbf20e02e7a7ddb1',
    RPC: '308835d837696bd43289528be7be151b21fe7cd7f12340cb68aa01a4bc588b1f',
    TRIE_ANCHORS: '21f6304b61c3b01bd2373c86ce32c77d443a5d15055aa9fc3c3fee075a68a7dc',
}


def metadata_extents(path, data, mine, registered):
    """Recognize Wave 18's existing owners, dispatch references and one native listing."""
    if path not in METADATA or sha(data) != METADATA[path]:
        return set()
    doc = json.loads(data)
    result = set()
    if path == TRIE_ANCHORS:
        for row in doc:
            key = (row['start'], row['end'])
            own, live = mine.get(key), registered.get(key)
            if (own and live and live.get('target') == 'node115'
                    and row.keys() == {'id', 'start', 'end', 'label', 'target_body_sha256'}
                    and row['id'] == own['id'] == live['id']
                    and row['target_body_sha256'] == live['target_body_sha256']):
                result.add(key)
        return result
    if path == ANCHOR_SUBSET:
        # The signed-dispatch audit quotes three complete registry rows.
        # All fields, including both source pointers, must still be identical.
        for row in doc:
            key = (row['start'], row['end'])
            own = mine.get(key)
            if (own and row == registered.get(key) and row['target'] == 'node115'
                    and row['id'] == own['id']
                    and row['source']['body_sha256'] == own['source_body_sha256']):
                result.add(key)
        return result
    for row in doc if path == OWNERS else doc['windows']:
        key = (row['start'], row['end']) if path == OWNERS else (int(row['start'], 16), int(row['end'], 16))
        own, live = mine.get(key), registered.get(key)
        if not own or not live or own['id'] != live['id'] or live.get('target') != 'node115':
            continue
        if path == OWNERS:
            if (row['id'] == own['id'] and row['old_dependency'] == own['dependency']
                    and row['dependency'] == live.get('dependency')):
                result.add(key)
        elif doc['target'] == TARGET_SHA256 and row.keys() == {'start', 'end', 'instructions'}:
            body = b''.join(bytes.fromhex(line.split()[1]) for line in row['instructions'])
            if len(body) == key[1] - key[0] and sha(body) == live['target_body_sha256']:
                result.add(key)
    return result


def load_occupied_intervals():
    intervals = []
    bw = load_registry(ROOT)
    mine = {(w['start'], w['end']): w for w in json.loads((HERE / 'census.json').read_text())['windows']}
    registered = {(w['start'], w['end']): w for w in bw['windows']
                  if w.get('id', '').startswith(WINDOW_PREFIX)}
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    for w in bw['windows']:
        if w.get('id', '').startswith(WINDOW_PREFIX):
            continue
        intervals.append((w['start'], w['end']))
    wi_root = ROOT / 'research/work-items'
    own_dir_name = HERE.name
    json_paths = list(sorted(wi_root.glob('*/*.json')))
    # Also exclude staged Wave-18 Part 1 if present in scratch so both Wave-18 packets are strictly disjoint
    w18_p1 = ROOT / 'work/scratch/wave18-chrono-uint/RE-002-node115-chrono-uint-wave18-census/census.json'
    if w18_p1.is_file():
        json_paths.append(w18_p1)
    for p in json_paths:
        if p.parent.name == own_dir_name or p.name == 'licenses.json':
            continue
        try:
            data = p.read_bytes()
            d = json.loads(data)
        except Exception:
            continue
        rows = None
        if isinstance(d, dict):
            for key in ('windows', 'entries', 'records', 'matches'):
                if isinstance(d.get(key), list) and d[key] and isinstance(d[key][0], dict):
                    rows = d[key]
                    break
        elif isinstance(d, list) and d and isinstance(d[0], dict):
            rows = d
        if not rows:
            continue
        archived = (archived_decoder_repeats(data, mine, registered, bw['evidence_sha256'])
                    if p == ROOT / DECODER_AUDIT else set())
        metadata = metadata_extents(str(p.relative_to(ROOT)), data, mine, registered)
        for w in rows:
            if is_target_disassembly(w):
                continue
            s = w.get('start', w.get('start_va'))
            e = w.get('end', w.get('end_va'))
            if s is None or e is None:
                continue
            if isinstance(s, str):
                s = int(s, 16) if s.startswith('0x') else int(s)
            if isinstance(e, str):
                e = int(e, 16) if e.startswith('0x') else int(e)
            if isinstance(s, int) and isinstance(e, int) and e > s:
                if (s, e) in metadata:
                    continue
                if (p, w.get('id'), s, e, w.get('sha256')) in placements:
                    continue
                if repeats_own_window(w, mine.get((s, e)), registered.get((s, e))):
                    continue
                if repeats_own_hex_rebuild(w, mine.get((s, e)), registered.get((s, e))):
                    continue
                if follows_own_window(w, mine.get((s, e)), registered.get((s, e))):
                    continue
                if (s, e) in archived and w.get('source') == 1296:
                    continue
                intervals.append((s, e))
    intervals.sort()
    merged = []
    for s, e in intervals:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps_any(merged, s: int, e: int) -> bool:
    idx = bisect.bisect_right(merged, (s, float('inf')))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


def parse_templates_from_deps(deps_dir: Path):
    objs = sorted({
        *deps_dir.glob(f'*{BIN_PREFIX}*.rcgu.o'),
        *deps_dir.glob(f'*{LIB_PREFIX}*.rcgu.o'),
    })
    rlibs = sorted({
        *deps_dir.glob('libblst-*.rlib'),
        *deps_dir.glob('libc_kzg-*.rlib'),
        *deps_dir.glob('libsecp256k1_sys-*.rlib'),
        *deps_dir.glob('libkeccak_asm-*.rlib'),
        *deps_dir.glob('librevm_*.rlib'),
        *deps_dir.glob('liballoy_*.rlib'),
        *deps_dir.glob('libark_*.rlib'),
        *deps_dir.glob('libk256-*.rlib'),
        *deps_dir.glob('libp256-*.rlib'),
        *deps_dir.glob('libnybbles-*.rlib'),
        *deps_dir.glob('libruint-*.rlib'),
    })
    if not objs and not rlibs:
        raise SystemExit(f'No compiled objects found in {deps_dir}')
    templates = {}

    def ingest_obj(raw: bytes):
        for names, body, rels in object_functions_xindex(raw):
            if len(body) < MIN_BYTES:
                continue
            dep_info, sym = None, None
            for n in names:
                info = classify_symbol(n)
                if info is not None:
                    dep_info, sym = info, n
                    break
            if not dep_info:
                continue
            rel_dicts = []
            masked = set()
            valid_rels = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 41, 42):
                    w = 4
                elif r_typ == 1:
                    w = 8
                else:
                    valid_rels = False
                    break
                rel_dicts.append({'offset': r_off, 'width': w, 'type': r_typ, 'addend': r_add})
                for k in range(r_off, min(r_off + w, len(body))):
                    masked.add(k)
            if not valid_rels:
                continue
            if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r['offset'], r['type'], r['addend']))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r['offset'], r['width'], r['type'], r['addend']) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                templates[key] = {
                    'dependency': dep_info[0],
                    'crate': dep_info[1],
                    'symbol': re.sub(r'\.llvm\.\d+$', '', sym),
                    'body': body,
                    'relocations': rel_dicts,
                    'masked': masked,
                }

    for obj_p in objs:
        raw = obj_p.read_bytes()
        if raw[:4] == b'\x7fELF':
            ingest_obj(raw)
    for rl in rlibs:
        for _, member in iter_ar_members(rl.read_bytes()):
            ingest_obj(member)
    return templates


def generate(deps_dir: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, rodata, datarelro, rel_map, fdes, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_occupied_intervals()
    templates = parse_templates_from_deps(deps_dir)

    fdes_by_len = {}
    for f in fdes:
        if f['section'] != '.text':
            continue
        s, e = f['start'], f['end']
        if e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        fdes_by_len.setdefault(e - s, []).append((s, e))

    matched = {}
    rejected_fp = 0
    for tpl in templates.values():
        body = tpl['body']
        sz = len(body)
        cands = fdes_by_len.get(sz)
        if not cands:
            continue
        rel_dicts = tpl['relocations']
        unm = [i for i in range(sz) if i not in tpl['masked']]
        step = max(1, len(unm) // 16)
        probe = [(unm[k], body[unm[k]]) for k in range(0, len(unm), step)]
        for s, e in cands:
            if s in matched:
                continue
            tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
            if any(tgt[i] != b for i, b in probe):
                continue
            res = compare(body, tgt, rel_dicts)
            if not res['relocation_qualified'] or res.get('relaxations'):
                continue
            locs = audit_locations(data, text, rodata, datarelro, rel_map, s, rel_dicts)
            if locs is None:
                rejected_fp += 1
                continue
            matched[s] = (s, e, tpl, res, locs)

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f'Internal overlap at {rows[i][0]:#x}')

    bodies_buf = bytearray()
    body_index = {}
    windows = []
    by_dep_w = Counter()
    by_dep_b = Counter()
    by_sym_w = Counter()
    by_sym_b = Counter()
    loc_proven_w = 0
    loc_proven_b = 0

    for s, e, tpl, res, locs in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        dep = tpl['dependency']
        by_dep_w[dep] += 1
        by_dep_b[dep] += e - s
        sh = re.sub(r'17h[0-9a-f]{16}E.*', '', tpl['symbol'])
        by_sym_w[sh] += 1
        by_sym_b[sh] += e - s
        if locs:
            loc_proven_w += 1
            loc_proven_b += e - s
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'evm',
            'dependency': dep,
            'crate': tpl['crate'],
            'source_kind': 'published-crate rebuild',
            'start': s,
            'end': e,
            'bytes': e - s,
            'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_qualified': True,
            'source_symbol': tpl['symbol'],
            'source_body_sha256': bsha,
            'source_body_offset': boff,
            'source_body_len': blen,
            'relocations': tpl['relocations'],
            'locations': locs,
        })

    (HERE / 'bodies.bin').write_bytes(bytes(bodies_buf))
    total_bytes = sum(w['bytes'] for w in windows)
    raw_bytes = sum(w['raw_equal_bytes'] for w in windows)
    summary = {
        'schema_version': 1,
        'target': TARGET,
        'target_sha256': TARGET_SHA256,
        'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)',
        'profile': 'opt-level=3, overflow-checks=true, lto="thin", workspace rlib+bin, tikv-jemallocator=0.6.0',
        'component': 'evm',
        'window_prefix': WINDOW_PREFIX,
        'window_count': len(windows),
        'total_bytes': total_bytes,
        'raw_equal_bytes': raw_bytes,
        'by_dependency': {
            dep: {'windows': by_dep_w[dep], 'bytes': by_dep_b[dep]}
            for dep in sorted(by_dep_b)
        },
        'location_proven_windows': loc_proven_w,
        'location_proven_bytes': loc_proven_b,
        'rejected_first_party_locations': rejected_fp,
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n')
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'({raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
        f'loc_proven={loc_proven_w}w/{loc_proven_b:,}B, '
        f'unique_tpl={len(body_index)}, bodies.bin={len(bodies_buf):,} B, fp_rejected={rejected_fp}'
    )
    print('By dependency:')
    for dep, b in by_dep_b.most_common(25):
        print(f'  {dep:42s}: {by_dep_w[dep]:5d}w / {b:9,d} B')
    print('Top 15 symbols:')
    for sh, b in by_sym_b.most_common(15):
        print(f'  {by_sym_w[sh]:5d}w / {b:9,d} B : {sh[:95]}')


def rebuild_harness(target_dir: Path) -> Path:
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps'
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env['CARGO_BUILD_JOBS'] = env.get('CARGO_BUILD_JOBS', '4')
    cmd = [
        'cargo', '+1.95.0', 'build',
        '--manifest-path', str(HERE / HARNESS_DIR / 'Cargo.toml'),
        '--release', '--target', 'x86_64-unknown-linux-gnu',
        '--offline', '--locked',
    ]
    subprocess.run(cmd, env=env, check=True)
    return target_dir / 'x86_64-unknown-linux-gnu/release/deps'


def verify(rebuild: bool = False):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, rodata, datarelro, rel_map, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_occupied_intervals()

    doc = json.loads((HERE / 'census.json').read_text())
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        reuse = os.environ.get('REVM18_REUSE_TARGET_DIR')
        if reuse:
            deps_dir = rebuild_harness(Path(reuse))
            tpls = parse_templates_from_deps(deps_dir)
            rebuilt_shas = {sha(t['body']) for t in tpls.values()}
        else:
            with tempfile.TemporaryDirectory(prefix='hl-revm-w18-') as td:
                deps_dir = rebuild_harness(Path(td))
                tpls = parse_templates_from_deps(deps_dir)
                rebuilt_shas = {sha(t['body']) for t in tpls.values()}

    windows = doc['windows']
    if len(windows) != doc['window_count']:
        raise SystemExit('window_count mismatch')

    prev_end = -1
    tot_b = 0
    raw_b = 0
    seen_ids = set()
    for w in windows:
        wid = w['id']
        if not wid.startswith(WINDOW_PREFIX) or wid in seen_ids:
            raise SystemExit(f'Invalid or duplicate window id: {wid}')
        seen_ids.add(wid)
        if w['component'] != 'evm' or not w.get('dependency'):
            raise SystemExit(f'Bad attribution on {wid}')
        sym = w['source_symbol']
        info = classify_symbol(sym)
        if info is None or info[0] != w['dependency']:
            raise SystemExit(f'Bad source_symbol/dependency on {wid}: {sym}')
        s, e = w['start'], w['end']
        if s < prev_end:
            raise SystemExit(f'Unsorted/overlapping window at {s:#x}')
        prev_end = e
        if fde_by_start.get(s) != e:
            raise SystemExit(f'Window {wid} is not a complete .eh_frame FDE')
        if overlaps_any(occupied, s, e):
            raise SystemExit(f'Window {wid} ({s:#x}..{e:#x}) overlaps occupied windows')
        body = bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        if len(body) != e - s or sha(body) != w['source_body_sha256']:
            raise SystemExit(f'Body hash/len mismatch on {wid}')
        if rebuilt_shas is not None and w['source_body_sha256'] not in rebuilt_shas:
            raise SystemExit(f'Rebuilt harness did not reproduce body {w["source_body_sha256"]} for {wid}')
        rels = w['relocations']
        masked = set()
        for r in rels:
            for k in range(r['offset'], min(r['offset'] + r['width'], len(body))):
                masked.add(k)
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
            raise SystemExit(f'Mask/length gate failed on {wid}')
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res.get('relaxations') or res['raw_equal_bytes'] != w['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed on {wid}')
        locs = audit_locations(data, text, rodata, datarelro, rel_map, s, rels)
        if locs is None or locs != w['locations']:
            raise SystemExit(f'Location ELF gate failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & Location-audited, '
        f'{tot_b:,} B ({raw_b:,}/{tot_b:,} = {100 * raw_b / max(tot_b, 1):.2f}% raw-equal), '
        f'0 first-party leakage, 0 overlaps, rebuild={rebuild}'
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--generate', type=Path, help='Generate census.json and bodies.bin from compiled deps dir')
    ap.add_argument('--verify', action='store_true', help='Verify committed census.json against node115')
    ap.add_argument('--rebuild', action='store_true', help='Rebuild harness offline --locked during --verify')
    args = ap.parse_args()
    if args.generate:
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == '__main__':
    main()
