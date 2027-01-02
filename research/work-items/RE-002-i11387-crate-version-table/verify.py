#!/usr/bin/env python3
"""RE-002 #11387: one machine-readable version, feature, and provenance table for all 131 z_vendor crates of node #115.

MIT. Static and offline; nothing is downloaded or executed.

For every z_vendor/<directory> named by a panic `Location` descriptor in #115 the
table records the crate, evidence (position count, descriptor count, digest of the
sorted (file, line, column) set, one descriptor and path VA), exhaustive crates.io
published-release scores (all 7,269 releases across all 124 crates in published.json),
replayed in-tree vendored scores, binary code/data refinements verified directly
against #115 bytes, cross-crate dependency constraints, binary-evidenced features
(with unrecovered closure explicitly marked), and explicit indistinguishability or
open-diff reasons for every remaining range row.

`--write` regenerates table.json; the default run requires table.json byte-identical
and runs all fail-closed corruption controls.
"""
import argparse
import copy
import glob
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA_OBJECTS = ROOT / 'research/work-items/RE-002-node115-data-objects'
sys.path.insert(0, str(DATA_OBJECTS))
import published  # noqa: E402
import scan  # noqa: E402
import versions  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
IMPORTED = ('research/work-items/RE-002-node115-data-objects/crate-releases.json',
            '3c6413ba1e84e8955e99dddd603d107cf488df00cfb47dbffe73fc3ac7ae90e5')
TYPEID_PACKET = HERE.parent / 'RE-002-i11387-typeid-version-rows'
HTTP_PACKET = HERE.parent / 'RE-002-i11389-typeid-http-stack'
# published.json names these features from a Location in a gated module, but the crate declares that module
# once with the feature and once without it, so the Location decides nothing.
WITHDRAWN_WITNESSES = {
    'h2': {'unstable': 'src/lib.rs declares mod frame under cfg(not(feature = "unstable")) and cfg(feature = "unstable")'},
    'serde_json': {'std': 'src/lib.rs declares mod ser under cfg(feature = "std") and cfg(not(feature = "std"))'},
}
SERDE = ('research/work-items/RE-002-i11387-serde-release-bound/records.json',
         'b2106c42cde70df12d159a3df84e66d4b0c4cb9afca331c46b813bdc7f59b3f9')
VERSION_RE = re.compile(r'(.+?)-(\d+\.\d+\.\d+.*)')

# Arkworks BN254 0.5.0 ATE_LOOP_COUNT (65 signed i8 entries) vs 0.5.0-alpha.0.
ARK_BN254_050_ATE_LOOP = bytes(
    x & 0xFF for x in [
        0, 0, 0, 1, 0, 1, 0, -1, 0, 0, -1, 0, 0, 0, 1, 0, 0, -1, 0, -1, 0, 0, 0, 1, 0, -1, 0, 0, 0,
        0, -1, 0, 0, 1, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, -1, 0, 1, 0, -1, 0, 0, 0, -1, 0,
        -1, 0, 0, 0, 1, 0, 1, 1,
    ]
)
ARK_BN254_ALPHA_ATE_LOOP = bytes(
    x & 0xFF for x in [
        0, 0, 0, 1, 0, 1, 0, -1, 0, 0, 1, -1, 0, 0, 1, 0, 0, 1, 1, 0, -1, 0, 0, 1, 0, -1, 0, 0, 0,
        0, 1, 1, 1, 0, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, 1, 1, 0, 0, -1, 0, 0, 0, 1, 1, 0,
        -1, 0, 0, 1, 0, 1, 1,
    ]
)
ITOA_DEC_DIGITS_LUT = ''.join(f'{i:02d}' for i in range(100)).encode('ascii')

# Explicit, audited explanation for remaining range rows.
RANGE_EXPLANATIONS = {
    'alloy-consensus': ('open_code_diff', '2.2.0 vs 2.3.0 differ in src/receipt/envelope.rs (custom Deserialize) and src/signed.rs:549 (fallback_decode UnexpectedType check)'),
    'alloy-eips': ('proven_indistinguishable_on_linux_x86_64', '2.2.0 excluded by alloy-consensus 2.3.0 (^2.3.0); 2.3.0..2.4.2 differ only in docs (eip2718/eip7685), cfg(feature="kzg") (c_kzg absent), additive EIP-8070 sidecar encoding (eip7594/sidecar.rs absent), and EIP-7910/8282 (BEACON_ROOTS, BUILDER_DEPOSIT_CONTRACT, eip7910, eip8282, and both 20-byte EIP-8282 contract addresses all absent from #115)'),
    'alloy-evm': ('proven_indistinguishable_on_linux_x86_64', 'constrained to 0.37.0/0.37.1 by revm 41.0.0; sole #115 file alloy-evm/src/eth/env.rs is byte-identical across 0.37.0/0.37.1 and does not reference EvmInternals or BlockEnvironment; all 5 diffed files (src/{env,evm,precompiles,traits}.rs, src/eth/block.rs) and EvmInternals/BlockEnvironment/PrecompilesMap/EthBlockExecutor/DynPrecompile are absent from #115'),
    'alloy-primitives': ('open_code_diff', '1.6.0 excluded by alloy-sol-types 1.6.1 (^1.6.1); 1.8.0/1.8.1 excluded by #115 BytesVisitor::visit_seq at 0x3efa2de..0x3efa307 (called from ContentDeserializer 0x3b54ba0 -> vtable 0x647af20 -> 0x3f14790 -> 0x45a698) passing unbounded (end - ptr) >> 5 directly to __rust_alloc without 1.8.0 MAX_PREALLOC = 1024*1024 clamp; 1.6.1..1.7.3 fit all 3 Locations'),
    'alloy-rlp': ('proven_indistinguishable_on_linux_x86_64', '0.3.15 vs 0.3.16 differ only by adding #[inline] pub fn decode_append'),
    'alloy-rpc-types-eth': ('proven_indistinguishable_on_linux_x86_64', '2.0.0..2.3.0 fit both Locations and alloy-consensus ^2.x; 2.0.0..2.0.5 have zero non-comment Rust code diff; 2.0.5->2.1.0 only changes doc comments in block.rs and request.rs::build_typed_simulate_transaction ("Transaction is not buildable" absent from #115); 2.1.0->2.2.0 only adds a test in block.rs and rewrites match->? in filter.rs (identical MIR); 2.2.0->2.3.0 only adds a test in receipt.rs and default type parameter L=RpcLog on FilterChanges (identical monomorphized code)'),
    'alloy-sol-types': ('open_code_diff', '1.6.0 vs 1.6.1 add Error::InvalidEventSignatureHash (not present in #115 .rodata)'),
    'alloy-trie': ('proven_indistinguishable_on_linux_x86_64', '0.9.3/0.9.4 excluded by #115 HashBuilder::update Vec<RlpNode> grow_amortized at 0x142489a (align=1, size=0x22=34B) and 0x14239f0/0x1423a30 (1-byte movb $0 at stride 0x22, matching 0.9.5+ RlpNode{len:u8,buf:[MaybeUninit<u8>;33]} vs 0.9.3/0.9.4 ArrayVec<u8,33> 36B align 4); 0.9.5..0.9.8 differ only in cfg(feature="account-ext"), TrieAccount::new, and src/proof/verify.rs (alloy-trie/src/account.rs, account_extension, alloy-trie/src/proof/verify.rs, ProofVerificationError, and ValueMismatch are all absent from #115)'),
    'anyhow': ('proven_indistinguishable_on_linux_x86_64', '1.0.101 excluded by #115 ErrorVTable object_backtrace call at +0x28 (0x1456897 ff 50 28) and expect("backtrace capture failed") at 0x1456a3e -> 0x63f7258 (src/error.rs:939:14, whereas 1.0.101 added object_reallocate_boxed shifting object_backtrace to +0x30 and moved line 939 to struct ErrorImpl); across 1.0.80..1.0.86, all diffs are docs, macro metavariable renames in ensure.rs, and an unused import under cfg(feature="backtrace") (zero runtime code diff)'),
    'arc-swap': ('proven_indistinguishable_on_linux_x86_64', '1.7.0..1.9.4 fit all 9 Locations; Pointer not aligned enough for RefCnt::TAG, arc-swap/src/weak.rs, and arc-swap/src/strategy/rw_lock.rs are absent from #115 (weak/rwlock-strategy OFF); for Arc/Option<Arc> (TAG=0), Debt::encode and check_tag fold out at compile time and Relaxed/Acquire/Release->SeqCst atomic loads/CAS emit identical x86-64 mov/lock cmpxchg'),
    'arrayvec': ('proven_indistinguishable_on_linux_x86_64', '0.7.4 and 0.7.6..0.7.9 fit the single array_string.rs Location; arrayvec/src/arrayvec.rs and cfg(feature="borsh") strings are absent from #115; in src/array_string.rs, #[repr(C)] {len:u32, xs:[u8;CAP]} matches x86-64 #[repr(Rust)] alignment-sorted layout, pop() chars().rev().next() == chars().next_back(), and as_ptr/AsRef<Path> are purely additive'),
    'axum-extra': ('proven_indistinguishable_on_linux_x86_64', '0.4.0-rc.1..0.8.0 fit the single Location and axum 0.6.x; sole #115 file src/extract/with_rejection.rs has 0 diff lines across all 16 releases, and all 13 other axum-extra module/rejection strings (TypedHeaderRejection, FormRejection, QueryRejection, ProtobufRejection, CookieJar, HostRejection, SchemeRejection, cookie/host/routing/response/middleware/typed_header) are absent from #115'),
    'bzip2-sys': ('proven_indistinguishable_on_linux_x86_64', '0.1.3..0.1.7 bundle bzip2 1.0.6 and are excluded by #115 bzip2 1.0.8 native match; 0.1.8+1.0.8..0.1.12+1.0.8 bundle identical bzip2 1.0.8 C sources and differ only in build.rs and cfg(not(windows))'),
    'const-hex': ('proven_indistinguishable_on_linux_x86_64', 'RE-002-i11387-const-hex-release-ambiguity proves 1.14.0 and 1.14.1 produce identical Linux x86-64 code/data'),
    'const-oid': ('proven_indistinguishable_on_linux_x86_64', '0.9.0..0.9.6 fit all 4 Locations; all 4 #115 descriptors (0x6407680..0x64076c8) belong solely to the 2 functions at 0x167b8a0..0x167bb80 (715 B, byte-identical across all 7 releases under rustc 1.95.0 -O), while const-oid/src/{db,encoder,parser,error}.rs and malformed OID/arc too big/trailing base128 strings are absent from #115'),
    'crossbeam-epoch': ('proven_indistinguishable_on_linux_x86_64', '0.9.19 vs 0.9.20 differ only in fmt::Pointer for Owned/Shared (src/atomic.rs), which compiles byte-identically under rustc 1.95.0 -C opt-level=3 for all Sized T (#115 links only crossbeam-deque 0.8.5, zero DST Pointable impls)'),
    'curve25519-dalek-ng': ('proven_indistinguishable_on_linux_x86_64', '3.0.2..4.1.1 have identical u64_backend Rust code (evidenced in #115); diffs are docs, nightly cfg_attr, avx2/ifma unused backends, and Cargo.toml rand_core/subtle-ng bumps'),
    'ethers-core': ('open_code_diff', '2.0.1-alpha.1..2.0.14 fit the single Location and ethabi 18.0.0'),
    'form_urlencoded': ('proven_indistinguishable_on_linux_x86_64', '1.2.1 vs 1.2.2 differ only in lifetime elision syntax (impl<\'a> -> impl ...<\'_>)'),
    'futures-core': ('open_code_diff', '0.3.31..0.3.34 fit the single Location and futures-channel 0.3.31 ^0.3.31; standalone rustc 1.95.0 probe matches identical functions across all 4'),
    'futures-util': ('open_code_diff', '0.3.27..0.3.31 fit all 12 Locations'),
    'httparse': ('open_code_diff', '1.9.0..1.9.2, 1.9.4, 1.9.5 fit all 10 Locations; standalone rustc 1.95.0 probe matches identical 6 functions (1,993 B) across all 5'),
    'httpdate': ('proven_indistinguishable_on_linux_x86_64', '1.0.2->1.0.3 only removes redundant `as u8` casts on u8 fields; 1.0.3->1.0.4 only modifies parse_rfc850_date, which is unlinked in #115 (0 hits for all 7 RFC 850 weekday prefixes "Monday, ".."Sunday, "; only HttpDate::fmt buffer at 0x61a79d is linked)'),
    'iana-time-zone': ('proven_indistinguishable_on_linux_x86_64', '0.1.57..0.1.65 fit all 4 Locations; sole Linux x86-64 source diff (tz_linux.rs:92 ok_or_else -> ok_or in 0.1.62) compiles to byte-identical 12,616 B .text under rustc 1.95.0 -C opt-level=3 (sha256 0a2b4f67...c6f8f3)'),
    'icu_collections': ('open_code_diff', '1.4.0 vs 1.5.0 fit all 19 Locations; coupled to icu_normalizer 1.4.3 (~1.4.0) vs 1.5.0 (~1.5.0)'),
    'icu_normalizer': ('open_code_diff', '1.4.3 vs 1.5.0 fit all 6 Locations and idna_adapter 1.2.0 ^1.4.3; differ in properties.rs singleton check'),
    'impl-serde': ('proven_indistinguishable_on_linux_x86_64', '0.4.0 vs 0.5.0 have identical src/serialize.rs; primitive-types 0.12.x requires ^0.4.0 when optional impl-serde feature is used'),
    'jsonrpsee-core': ('proven_indistinguishable_on_linux_x86_64', '0.26.2 excluded by #115 prepare_error at 0x2e38869..0x2e38a65 calling serde_json::from_slice::<InvalidRequest> (0x1d782c0 -> 0x1f91a70 checking \'[\'/\'{\') directly with no &RawValue / starts_with(\'{\') pre-check; across 0.25.0..0.26.1, jsonrpsee-core/src/server/subscription.rs (SubscriptionId/SubscriptionPermit/unsubscribe) and src/middleware/ (RpcLogger) are absent from #115, leaving only lifetime elision and additive ToRpcParams'),
    'jsonrpsee-types': ('proven_indistinguishable_on_linux_x86_64', '0.25.0..0.26.1 (0.26.2 excluded via jsonrpsee-core coupling) have identical compiled code (0.25.1->0.26.0 changes only lifetime elision syntax Params<\'_>/ParamsSequence<\'_>)'),
    'k256': ('proven_indistinguishable_on_linux_x86_64', '0.13.3 vs 0.13.4 differ only in src/schnorr* (adding sign_raw/verify_raw); #115 contains no k256 schnorr paths or BIP0340 symbols'),
    'keccak-asm': ('proven_indistinguishable_on_linux_x86_64', '0.1.5..0.1.8 have zero non-comment Rust source diff; RE-002-node115-keccak-version-compare also shows sha3-asm assembly is identical across 0.1.8/0.1.9'),
    'lru': ('proven_indistinguishable_on_linux_x86_64', '0.16.1 (hashbrown ^0.15.2) and 0.17.0..0.18.2 (hashbrown ^0.17.0) excluded by #115 lru put at 0x24a614e calling 0x2502130 -> 0x6431990 (z_vendor/hashbrown-0.16.1/src/raw/mod.rs:91:9); 0.16.2->0.16.3 is a Miri Stacked Borrows cast provenance fix with identical x86-64 codegen, and 0.16.3->0.16.4 only adds *_with_key wrappers whose delegation inlines identically'),
    'lz4_flex': ('proven_indistinguishable_on_linux_x86_64', '0.11.6 vs 0.11.7 differ only by 1 line in unsafe src/block/decompress.rs, which is not compiled under #115 evidenced safe-decode feature (src/block/decompress_safe.rs)'),
    'memchr': ('proven_indistinguishable_on_linux_x86_64', '2.7.3..2.8.2 fit all 9 Locations and reproduce the exact same 6 #115 FDEs; memmem/packedpair have 0 hits in #115, arch::all::memchr is cfg(not(target_feature = "sse2")) on x86_64, and vector.rs diff is big-endian NEON only'),
    'mio': ('proven_indistinguishable_on_linux_x86_64', '1.2.0 excluded by #115 epoll_wait i32::MAX timeout clamp at 0x5ceedd0..0x5ceedfc (added in 1.2.1); 1.2.1..1.2.6 differ on Linux x86-64 only in docs, foreign-OS cfgs, and UDS (mio/tokio UDS paths and UnixListener/UnixDatagram absent from #115)'),
    'num_cpus': ('proven_indistinguishable_on_linux_x86_64', '1.13.0/1.13.1 excluded by cgroups v2 strings (0x93ee1f cpu.max, 0x94a00b cgroup.controllers) and compiled FDEs 0x5ba9c20/0x5ba9ca0; 1.14.0..1.17.0 differ only in target_os = "aix"'),
    'openssl': ('proven_indistinguishable_on_linux_x86_64', '0.10.70..0.10.73 fit all 9 Locations; all diffed OpenSSL C symbols (EVP_rc2_cbc, EVP_rc2_40_cbc, PKCS12_create, EVP_MD_fetch, EVP_CIPHER_fetch, EVP_PKEY_get_base_id/EVP_PKEY_base_id) and all 9 pkey::Id::Debug strings are absent from #115; remaining diffs are cfg(awslc)/cfg(boringssl)/docs/tests'),
    'openssl-sys': ('proven_indistinguishable_on_linux_x86_64', '0.9.105..0.9.109 (or subset allowed by openssl) differ only in build/ discovery scripts, zero src/ diff'),
    'parking_lot': ('proven_indistinguishable_on_linux_x86_64', '0.12.2 vs 0.12.3 differ only by #[cfg(feature = "arc_lock")] pub use re-export in src/lib.rs'),
    'parking_lot_core': ('proven_indistinguishable_on_linux_x86_64', '0.9.4..0.9.12 fit all 14 Locations; DeadlockedThread / deadlock_detection absent from #115, 0.9.4->0.9.5 timespec literal vs mem::zeroed() compiles byte-identically under rustc 1.95.0 -O, and all other diffs are non-Linux (unix.rs/Windows/SGX/Wasm), tests, docs, or unused re-export'),
    'primitive-types': ('proven_indistinguishable_on_linux_x86_64', '0.7.3 excluded by ethabi 18.0.0 -> ethereum-types ^0.14 -> primitive-types ^0.12 and impl-serde 0.4.0; 0.12.1 vs 0.12.2 differ only in cfg(feature="json-schema") (0xPrefixedHexString absent) and U256::to_f64_lossy (2^128 f64 absent from .rodata, 1277-lzcnt absent from .text)'),
    'ripemd': ('proven_indistinguishable_on_linux_x86_64', '0.1.2 vs 0.1.3 differ only by #[cfg(feature = "oid")] impl AssociatedOid'),
    'sec1': ('open_code_diff', '0.3.0-pre.4, 0.3.0, 0.7.3 fit the single Location'),
    'secp256k1': ('proven_indistinguishable_on_linux_x86_64', '0.31.0 vs 0.31.1 differ only in #[deprecated] notes, unit tests, and 4 cfg(feature="serde") visitor closures whose strings are all absent from #115'),
    'serde': ('proven_indistinguishable_on_linux_x86_64', '1.0.220..1.0.226 fail Locations and 1.0.230 excluded by RE-002-i11387-serde-release-bound; 1.0.227->1.0.228 only changes build.rs/docsrs cfg, and 1.0.228->1.0.229 is codegen-identical'),
    'serde_core': ('proven_indistinguishable_on_linux_x86_64', '1.0.220..1.0.226 fail Locations and 1.0.230 excluded by RE-002-i11387-serde-release-bound; 1.0.227->1.0.228 only changes build.rs/docsrs cfg, and 1.0.228->1.0.229 is codegen-identical'),
    'serde_json': ('proven_indistinguishable_on_linux_x86_64', '1.0.149 excluded by #115 MapAccess::next_key_seed 0x158f530 (checks 0x22/0x7d added in 1.0.150); across 1.0.150..1.0.152, $serde_json::private::Number is absent from #115 (cfg(feature="arbitrary_precision") OFF, neutralizing de.rs:948 buf!="-0"), 0 cvtsd2ss instructions exist across all 83,719,936 B of #115 .text (proving Number::as_f32 N::Float(n)=>Some(n as f32) is uninstantiated), and remaining diffs are doc URL, unused RawValue::from_string_unchecked (debug_assert! only), and identical-codegen usize::max_value->usize::MAX'),
    'serde_path_to_error': ('proven_indistinguishable_on_linux_x86_64', '0.1.12..0.1.15 excluded by #115 Path::fmt (0x5c5f3e0) + Segment::fmt (0x5c5f130) added in 0.1.16; 0.1.16..0.1.19 differ only in #![doc(html_root_url)] and #![allow(clippy::...)]'),
    'sha2': ('proven_indistinguishable_on_linux_x86_64', 'constrained to 0.10.0..0.10.9 by k256 ^0.10; sole K64X2 SHA-512 table (0x4575e0) belongs to sha2-0.9.9 (0x5c63250/0x5c63eb0), while z_vendor/sha2/src/sha512, soft_compact, and SHA-256/SHA-512 OID DER bytes are absent from #115, leaving zero x86-64 SHA-256 code diff across 0.10.0..0.10.9'),
    'smallvec': ('proven_indistinguishable_on_linux_x86_64', '1.13.1 vs 1.13.2 differ only in SmallVec::insert (reordering panic!("index exceeds length")); that panic message is absent from #115 .rodata, proving SmallVec::insert is uninstantiated'),
    'socket2': ('proven_indistinguishable_on_linux_x86_64', 'constrained to 0.6.3..0.6.7 by tokio 1.53.x evidenced net feature (^0.6.3) and sibling exclusion of 0.4.10/0.5.7; socket2/src/sys/unix.rs and socket2/src/sockaddr.rs (AF_UNIX pathname helpers) are absent from #115, and all remaining Linux x86-64 diffs are purely additive (AF_IUCV, min_ttl_v4, min_hopcount_v6, as_mut_ptr, Send for MsgHdr/MsgHdrMut), codegen-identical (MsgHdr::with_addr), or non-Linux cfgs'),
    'tokio': ('proven_indistinguishable_on_linux_x86_64', '1.53.0 vs 1.53.1 differ only in cfg(tokio_unstable) src/runtime/time_alt/* (absent in #115) and Windows src/signal/windows/sys.rs'),
    'want': ('proven_indistinguishable_on_linux_x86_64', '0.3.0 excluded by raw-equal 274 B want::Giver::poll_want at 0x5d0df80 (no log::trace! calls/strings); 0.3.1 vs 0.3.2 differ only by adding #[inline] pub fn unwant(&mut self), uncalled by hyper 0.14.29'),
    'zmij': ('proven_indistinguishable_on_linux_x86_64', '1.0.22 vs 1.0.23 differ only in #![doc(html_root_url)] and not(miri) cfg'),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def pinned(rel, digest):
    data = (ROOT / rel).read_bytes()
    need(digest is None or sha(data) == digest, f'input digest changed: {rel}')
    return data


def parse_ver(v):
    m = re.match(r'^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$', v)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4))


def cmp_pre(a, b):
    if a is None and b is None:
        return 0
    if a is None:
        return 1
    if b is None:
        return -1
    pa, pb = a.split('.'), b.split('.')
    for x, y in zip(pa, pb):
        if x == y:
            continue
        xi, yi = x.isdigit(), y.isdigit()
        if xi and yi:
            return -1 if int(x) < int(y) else 1
        if xi != yi:
            return -1 if xi else 1
        return -1 if x < y else 1
    return -1 if len(pa) < len(pb) else (1 if len(pa) > len(pb) else 0)


def cmp_ver(a, b):
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    return cmp_pre(a[3], b[3])


def semver_key(v):
    p = parse_ver(v)
    if not p:
        return ((0, 0, 0), 0, (), v)
    pre = () if p[3] is None else tuple((0, int(x), '') if x.isdigit() else (1, 0, x) for x in p[3].split('.'))
    return (p[:3], 1 if p[3] is None else 0, pre, v)


def matches_comparator(ver_str, comp):
    comp = comp.strip()
    if comp in ('*', ''):
        return True
    v = parse_ver(ver_str)
    if v is None:
        return False
    m = re.match(r'^(>=|<=|>|<|=|\^|~)?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$', comp)
    need(m is not None, f'unsupported comparator: {comp}')
    op = m.group(1) or '^'
    a = int(m.group(2))
    b = int(m.group(3)) if m.group(3) is not None else None
    c = int(m.group(4)) if m.group(4) is not None else None
    pre = m.group(5)
    low = (a, b or 0, c or 0, pre)
    if v[3] is not None:
        if pre is None or v[:3] != low[:3]:
            return False
    if op == '=':
        if b is None:
            return v[0] == a
        if c is None:
            return v[0] == a and v[1] == b
        return cmp_ver(v, low) == 0
    if op == '>=':
        return cmp_ver(v, low) >= 0
    if op == '>':
        if b is None:
            return v[0] > a
        if c is None:
            return (v[0], v[1]) > (a, b)
        return cmp_ver(v, low) > 0
    if op == '<=':
        if b is None:
            return v[0] <= a
        if c is None:
            return (v[0], v[1]) <= (a, b)
        return cmp_ver(v, low) <= 0
    if op == '<':
        return cmp_ver(v, low) < 0
    if op == '~':
        if cmp_ver(v, low) < 0:
            return False
        if b is None:
            return v[0] == a
        return v[0] == a and v[1] == b
    if op == '^':
        if cmp_ver(v, low) < 0:
            return False
        if a > 0:
            return v[0] == a
        if b is not None and b > 0:
            return v[0] == 0 and v[1] == b
        if c is not None:
            return v[0] == 0 and v[1] == 0 and v[2] == c
        if b is not None:
            return v[0] == 0 and v[1] == 0
        return v[0] == 0
    raise ValueError(f'unexpected op: {op}')


def matches_req(ver_str, req_str):
    return all(matches_comparator(ver_str, comp) for comp in req_str.split(','))


def source_roots():
    """crate -> version -> list of directories holding that release's sources."""
    out = {}
    for pat in (str(ROOT / 'src/*/vendor/*'), str(ROOT / 'src/*/*/vendor/*')):
        for d in glob.glob(pat):
            m = VERSION_RE.fullmatch(Path(d).name)
            if m and (Path(d) / 'Cargo.toml').is_file():
                out.setdefault(m[1], {}).setdefault(m[2], []).append(d)
    return out


def origin(path):
    return str(Path(path).relative_to(ROOT))


def verify_binary_refinements(node, found_positions):
    """Re-verify every binary code/data refinement directly against #115 bytes offline.

    Returns (binary_exclusions: dict[dir -> dict[ver -> reason]], witnesses: dict[dir -> dict]).
    """
    exclusions = {}
    witnesses = {}

    # 1. hyper 0.14.29 vs 0.14.30: ChunkedState::BodyLf (jump table 0x6162b0[7] -> 0x2e2ef8e)
    #    at 0x2e2f00a executes `41 b4 01 80 fb 0a` (mov $0x1, %r12b [ChunkedState::Size]; cmp $0xa, %bl).
    #    0.14.30 changed this line to ChunkedState::Start (discriminant 0).
    jt_entry7 = struct.unpack('<i', node.read(0x6162B0 + 7 * 4, 4))[0]
    need(0x6162B0 + jt_entry7 == 0x2E2EF8E, 'hyper ChunkedState::BodyLf jump table mismatch')
    body_lf_bytes = node.read(0x2E2F00A, 6)
    need(body_lf_bytes == b'\x41\xb4\x01\x80\xfb\x0a', f'hyper 0x2e2f00a bytes mismatch: {body_lf_bytes.hex()}')
    exclusions['hyper'] = {'0.14.30': 'binary_witness:0x2e2f00a:ChunkedState::Size(1)_not_Start(0)'}
    witnesses['hyper'] = {
        'function_va': '0x2e2d6a0..0x2e2f89e',
        'jump_table_va': '0x6162b0',
        'body_lf_entry_va': '0x2e2ef8e',
        'discriminator_va': '0x2e2f00a',
        'bytes_hex': body_lf_bytes.hex(),
        'meaning': 'mov $0x1, %r12b (ChunkedState::Size) on LF; 0.14.30 emits ChunkedState::Start (0)',
    }

    # 2. ark-bn254 0.5.0 vs 0.5.0-alpha.0: 65-byte ATE_LOOP_COUNT constant at 0x9426b0.
    ate_bytes = node.read(0x9426B0, len(ARK_BN254_050_ATE_LOOP))
    need(ate_bytes == ARK_BN254_050_ATE_LOOP, 'ark-bn254 0.5.0 ATE_LOOP_COUNT mismatch at 0x9426b0')
    need(ARK_BN254_ALPHA_ATE_LOOP not in node.data, 'unexpected ark-bn254 0.5.0-alpha.0 ATE_LOOP_COUNT found')
    exclusions['ark-bn254'] = {'0.5.0-alpha.0': 'binary_witness:0x9426b0:ATE_LOOP_COUNT_0.5.0'}
    witnesses['ark-bn254'] = {
        'rodata_va': '0x9426b0',
        'length': len(ARK_BN254_050_ATE_LOOP),
        'sha256': sha(ate_bytes),
        'meaning': '65-byte ATE_LOOP_COUNT array matches 0.5.0 and differs from 0.5.0-alpha.0',
    }

    # 3. itoa 1.0.11 vs 1.0.7..1.0.9, 1.0.14, 1.0.17:
    #    - 200-byte DEC_DIGITS_LUT at 0x45b871 (removed in 1.0.17)
    #    - 0x1704c99: cmp $0xb, %rax; ja 0x1704cb2 (I32_MAX_LEN=11) -> LEA 0x640bf88 (itoa/src/lib.rs:215:1)
    #    - 0x243c021: cmp $0xa, %rax; ja 0x243c037 (U32_MAX_LEN=10) -> LEA 0x642fb58 (itoa/src/lib.rs:215:1)
    #    Only 1.0.11 places impl_Integer!(i8..u32 as u32) at line 215 (1.0.7..1.0.9 at line 205; 1.0.14/1.0.17 have non-code at line 224).
    lut_bytes = node.read(0x45B871, len(ITOA_DEC_DIGITS_LUT))
    need(lut_bytes == ITOA_DEC_DIGITS_LUT, 'itoa DEC_DIGITS_LUT mismatch at 0x45b871')
    i32_chk = node.read(0x1704C99, 6)
    need(i32_chk == b'\x48\x83\xf8\x0b\x77\x13', f'itoa i32 check mismatch at 0x1704c99: {i32_chk.hex()}')
    i32_lea = node.read(0x1704CB2, 7)
    need(i32_lea[:3] == b'\x48\x8d\x3d' and 0x1704CB2 + 7 + struct.unpack('<i', i32_lea[3:])[0] == 0x640BF88,
         'itoa 0x1704cb2 LEA target mismatch')
    u32_chk = node.read(0x243C021, 6)
    need(u32_chk == b'\x48\x83\xf8\x0a\x77\x10', f'itoa u32 check mismatch at 0x243c021: {u32_chk.hex()}')
    u32_lea = node.read(0x243C037, 7)
    need(u32_lea[:3] == b'\x48\x8d\x3d' and 0x243C037 + 7 + struct.unpack('<i', u32_lea[3:])[0] == 0x642FB58,
         'itoa 0x243c037 LEA target mismatch')
    # Verify both 0x640bf88 and 0x642fb58 encode line 215, col 1
    need(struct.unpack('<II', node.read(0x640BF88 + 16, 8)) == (215, 1), '0x640bf88 not line 215:1')
    need(struct.unpack('<II', node.read(0x642FB58 + 16, 8)) == (215, 1), '0x642fb58 not line 215:1')
    exclusions['itoa'] = {
        v: 'binary_witness:0x1704c99,0x243c021,0x45b871:u32/i32_impl_Integer_at_line_215_and_DEC_DIGITS_LUT'
        for v in ('1.0.7', '1.0.8', '1.0.9', '1.0.14', '1.0.17')
    }
    witnesses['itoa'] = {
        'dec_digits_lut_va': '0x45b871',
        'i32_max_len_11_va': '0x1704c99',
        'i32_loc_va': '0x640bf88',
        'u32_max_len_10_va': '0x243c021',
        'u32_loc_va': '0x642fb58',
        'meaning': 'I32_MAX_LEN(11) and U32_MAX_LEN(10) panic paths point to src/lib.rs:215:1 (1.0.11 only) and 200-byte DEC_DIGITS_LUT is present (removed in 1.0.17)',
    }

    # 4. serde_json 1.0.149 excluded by MapAccess::next_key_seed at 0x158f530..0x158f693:
    #    1.0.150+ added direct checks for `"` (0x22) and `}` (0x7d) returning ErrorCode::ExpectedSomeValue (0x15)
    #    and KeyMustBeAString (0x11) at 0x158f635..0x158f67a.
    sj_quote = node.read(0x158F635, 6)
    sj_brace = node.read(0x158F64C, 6)
    sj_err_brace = node.read(0x158F652, 9)
    sj_err_key = node.read(0x158F673, 9)
    need(sj_quote == b'\x49\x83\xf9\x22\x75\x0e', f'serde_json quote check mismatch: {sj_quote.hex()}')
    need(sj_brace == b'\x41\x83\xf9\x7d\x75\x21', f'serde_json brace check mismatch: {sj_brace.hex()}')
    need(sj_err_brace == b'\x48\xc7\x44\x24\x08\x15\x00\x00\x00', 'serde_json ExpectedSomeValue(0x15) mismatch')
    need(sj_err_key == b'\x48\xc7\x44\x24\x08\x11\x00\x00\x00', 'serde_json KeyMustBeAString(0x11) mismatch')
    need(b'$serde_json::private::Number' not in node.data, 'unexpected serde_json arbitrary_precision literal in #115')
    need(re.search(rb'\xf2[\x40-\x4f]?\x0f\x5a', node.raw('.text')) is None, 'unexpected cvtsd2ss instruction in #115 .text')
    exclusions['serde_json'] = {'1.0.149': 'binary_witness:0x158f635,0x158f64c:next_key_seed_1.0.150+_quote_brace_check'}
    witnesses['serde_json'] = {
        'function_va': '0x158f530..0x158f693',
        'quote_check_va': '0x158f635',
        'brace_check_va': '0x158f64c',
        'absent_arbitrary_precision': '$serde_json::private::Number',
        'cvtsd2ss_count_in_text': 0,
        'meaning': 'MapAccess::next_key_seed checks b\'"\' (0x22) and b\'}\' (0x7d) with ErrorCode 0x15/0x11 (excluding 1.0.149); arbitrary_precision is absent and 0 cvtsd2ss instructions exist in #115 .text (proving Number::as_f32 is uninstantiated), making 1.0.150..1.0.152 indistinguishable on Linux x86-64',
    }

    # 5. num_cpus 1.13.0/1.13.1 excluded by cgroups v2 strings (added in 1.14.0) and compiled FDEs 0x5ba9c20/0x5ba9ca0.
    need(node.read(0x93EE1F, 7) == b'cpu.max', 'num_cpus cpu.max string mismatch at 0x93ee1f')
    need(node.read(0x94A00B, 18) == b'cgroup.controllers', 'num_cpus cgroup.controllers string mismatch at 0x94a00b')
    exclusions['num_cpus'] = {
        '1.13.0': 'binary_witness:0x93ee1f,0x94a00b:cgroups_v2_added_in_1.14.0',
        '1.13.1': 'binary_witness:0x93ee1f,0x94a00b:cgroups_v2_added_in_1.14.0',
    }
    witnesses['num_cpus'] = {
        'cpu_max_va': '0x93ee1f',
        'cgroup_controllers_va': '0x94a00b',
        'matched_fdes': ['0x5ba9c20', '0x5ba9ca0', '0x5ba9dc0'],
        'meaning': 'cgroups v2 support (cpu.max / cgroup.controllers) and compiled FDEs 0x5ba9c20/0x5ba9ca0 appear in 1.14.0..1.17.0, absent in 1.13.0/1.13.1',
    }

    # 6. bzip2-sys 0.1.3..0.1.7 bundle bzip2 1.0.6, excluded by #115's 17,677-byte raw-equal bzip2 1.0.8 BZ2_decompress at 0x6318940.
    bz2_sha = '85e1ad3f72288a4e72063e10bb2f55bc4b4cd039f80c881163df9a70fa0b2c3f'
    bz2_bytes = node.read(0x6318940, 17677)
    need(sha(bz2_bytes) == bz2_sha, 'bzip2 1.0.8 BZ2_decompress digest mismatch at 0x6318940')
    bzip_linked = ROOT / 'research/work-items/RE-002-node115-bzip2-block-decoder-link/linked-code.bin'
    need(bzip_linked.is_file() and sha(bzip_linked.read_bytes()[:17677]) == bz2_sha, 'bzip2 1.0.8 linked-code.bin mismatch')
    exclusions['bzip2-sys'] = {
        v: 'binary_witness:0x6318940:bzip2_1.0.8_BZ2_decompress_not_1.0.6'
        for v in ('0.1.3', '0.1.4', '0.1.5', '0.1.6', '0.1.7')
    }
    witnesses['bzip2-sys'] = {
        'native_packet': 'research/work-items/RE-002-node115-bzip2-block-decoder-link/linked-comparison.json',
        'decompress_va': '0x6318940..0x631ce4d',
        'body_sha256': bz2_sha,
        'meaning': '17,677-byte raw-equal bzip2 1.0.8 BZ2_decompress excludes 0.1.3..0.1.7 (which bundle bzip2 1.0.6)',
    }

    # 7. idna_adapter 1.1.0 vs 1.2.0: 1.1.0 depends on unicode-normalization, 1.2.0 depends on icu_normalizer (present in #115).
    need('icu_normalizer' in found_positions and len(found_positions['icu_normalizer']) == 6,
         'icu_normalizer Locations missing')
    exclusions['idna_adapter'] = {
        '1.1.0': 'dependency_presence:icu_normalizer_present_in_#115_only_used_by_idna_adapter_1.2.0'
    }
    witnesses['idna_adapter'] = {
        'icu_normalizer_positions': len(found_positions['icu_normalizer']),
        'meaning': 'idna_adapter 1.1.0 uses unicode-normalization; only 1.2.0 depends on icu_normalizer (6 Locations in #115)',
    }

    # 8. want 0.3.0 excluded by node #115 274-byte raw-equal want::Giver::poll_want at 0x5d0df80..0x5d0e092
    #    (want 0.3.0 depended on log and emitted trace! literals; 0.3.1 removed log completely).
    want_sha = 'e2681c5abdda1fb20b16bf62a96608660391bd71cd59a2ff7dd5d0884cbaec1c'
    want_bytes = node.read(0x5D0DF80, 274)
    need(sha(want_bytes) == want_sha, 'want::Giver::poll_want digest mismatch at 0x5d0df80')
    want_linked = ROOT / 'research/work-items/RE-002-node115-utf8-want-link/linked-code.bin'
    need(want_linked.is_file() and sha(want_linked.read_bytes()[304:578]) == want_sha,
         'want::Giver::poll_want linked-code.bin mismatch')
    for log_lit in (b'poll_want: taker wants!', b'poll_want: closed', b'signal found waiting giver'):
        need(log_lit not in node.data, f'unexpected want 0.3.0 log literal in #115: {log_lit!r}')
    exclusions['want'] = {
        '0.3.0': 'binary_witness:0x5d0df80:want_0.3.1+_Giver_poll_want_no_log_trace'
    }
    witnesses['want'] = {
        'linked_packet': 'research/work-items/RE-002-node115-utf8-want-link/linked-comparison.json',
        'poll_want_va': '0x5d0df80..0x5d0e092',
        'body_sha256': want_sha,
        'meaning': '274-byte raw-equal want::Giver::poll_want (no log::trace!) and absence of want 0.3.0 trace literals exclude 0.3.0',
    }

    # 9. k256 feature precomputed-tables evidenced by #115 .data GEN_LOOKUP_TABLE at 0x64f3cd8 (31,704 B)
    #    with R_X86_64_RELATIVE relocation at 0x64fb8a8 -> 0x2f265e0 (precompute_gen_lookup_table).
    k256_sha = '0609d7118389f2086afa1ea564d1baaebdf2d68f58e9502036b14721d157e772'
    k256_bytes = node.read(0x64F3CD8, 31704)
    need(sha(k256_bytes) == k256_sha, 'k256 GEN_LOOKUP_TABLE digest mismatch at 0x64f3cd8')
    k256_rel = node.relocations().get(0x64FB8A8)
    need(k256_rel == (8, '', 0x2F265E0), f'k256 GEN_LOOKUP_TABLE reloc mismatch at 0x64fb8a8: {k256_rel}')
    witnesses['k256'] = {
        'gen_lookup_table_va': '0x64f3cd8..0x64fb8b0',
        'size': 31704,
        'body_sha256': k256_sha,
        'init_reloc_va': '0x64fb8a8',
        'init_fn_va': '0x2f265e0',
        'evidenced_feature': 'precomputed-tables',
        'meaning': '31,704-byte k256::arithmetic::mul::GEN_LOOKUP_TABLE in .data with Lazy initializer 0x2f265e0 proves precomputed-tables feature',
    }

    # 10. icu_normalizer 1.4.3 vs 1.5.0 (and coupled icu_collections 1.4.0 vs 1.5.0):
    #     #115 .rodata carries both verbatim compiled uts46d_v1 tables from icu_normalizer_data 1.5.0
    #     (6,224 B at 0x62b2ac and 35,024 B at 0x62cafc; 1.4.0 has 2,524 B and 25,452 B, 0/2 present).
    #     icu_normalizer 1.4.3 requires icu_normalizer_data ~1.4.0; only 1.5.0 uses ~1.5.0 (and
    #     requires icu_collections ~1.5.0, pinning icu_collections to exact 1.5.0 as well).
    uts46_0_sha = 'cfdd4cc7226c449b1dd920747215905bb4dd7cd08a15551ff6f5aaaf6b88cbb3'
    uts46_1_sha = '8a97cfde3e477df053b726cd8cf11c7d5296aa61074e7461959aa29f3c2faa99'
    need(sha(node.read(0x62B2AC, 6224)) == uts46_0_sha, 'icu_normalizer_data 1.5.0 uts46d_v1[0] mismatch at 0x62b2ac')
    need(sha(node.read(0x62CAFC, 35024)) == uts46_1_sha, 'icu_normalizer_data 1.5.0 uts46d_v1[1] mismatch at 0x62cafc')
    exclusions['icu_normalizer'] = {
        '1.4.3': 'binary_witness:0x62b2ac,0x62cafc:icu_normalizer_data_1.5.0_uts46d_v1_tables'
    }
    witnesses['icu_normalizer'] = {
        'uts46d_v1_table0_va': '0x62b2ac..0x62cafc',
        'uts46d_v1_table0_size': 6224,
        'uts46d_v1_table0_sha256': uts46_0_sha,
        'uts46d_v1_table1_va': '0x62cafc..0x6353cc',
        'uts46d_v1_table1_size': 35024,
        'uts46d_v1_table1_sha256': uts46_1_sha,
        'meaning': '41,248 B verbatim icu_normalizer_data 1.5.0 uts46d_v1 tables in #115 .rodata prove icu_normalizer 1.5.0 (excluding 1.4.3 which requires ~1.4.0) and cascade to icu_collections 1.5.0 (~1.5.0)',
    }

    # 11. alloy-consensus 2.2.0 vs 2.3.0:
    #     2.3.0 added `if decoded.ty() != 0 { return Err(Eip2718Error::UnexpectedType(0)); }` in
    #     Signed::fallback_decode (src/signed.rs:549). In #115's EthereumTxEnvelope::decode_2718
    #     fallback_decode (0x22df05d..0x22df470), after Legacy fails, each non-legacy decoder
    #     (Eip7702 0x2987a00, Eip1559 0x2987130, Eip4844 0x29875e0, Eip2930 0x2986c90) unconditionally
    #     drops its decoded tx (0x22fb3f0/0x22fb2f0/0x230fe00/0x230fec0) and returns
    #     Err(Eip2718Error::UnexpectedType(0)) at 0x22df45e (impossible in 2.2.0).
    for va, expected_hex, label in (
        (0x22DF0A6, 'e855896a00', 'fallback Eip7702 decode call'),
        (0x22DF169, 'e882c20100', 'fallback Eip7702 unconditional drop'),
        (0x22DF18B, 'e8a07f6a00', 'fallback Eip1559 decode call'),
        (0x22DF25A, 'e891c00100', 'fallback Eip1559 unconditional drop'),
        (0x22DF27C, 'e85f836a00', 'fallback Eip4844 decode call'),
        (0x22DF31A, 'e8e10a0300', 'fallback Eip4844 unconditional drop'),
        (0x22DF35D, 'e82e796a00', 'fallback Eip2930 decode call'),
        (0x22DF442, 'e8790a0300', 'fallback Eip2930 unconditional drop'),
        (0x22DF45E, '41be0500000041bc0a00000031d2', 'fallback Err(UnexpectedType(0))'),
    ):
        got = node.read(va, len(expected_hex) // 2).hex()
        need(got == expected_hex, f'alloy-consensus 2.3.0 witness mismatch at {hex(va)} ({label}): {got}')
    exclusions['alloy-consensus'] = {
        '2.2.0': 'binary_witness:0x22df05d..0x22df470:Signed_fallback_decode_ty_ne_0_drop_UnexpectedType_0'
    }
    witnesses['alloy-consensus'] = {
        'fallback_decode_va': '0x22df05d..0x22df470',
        'unexpected_type_0_va': '0x22df45e',
        'drop_calls': ['0x22df169->0x22fb3f0', '0x22df25a->0x22fb2f0', '0x22df31a->0x230fe00', '0x22df442->0x230fec0'],
        'meaning': 'Signed::fallback_decode unconditionally drops non-legacy txs and returns Err(UnexpectedType(0)), proving alloy-consensus 2.3.0 (src/signed.rs:549 guard) and excluding 2.2.0; cascades to exclude alloy-eips 2.2.0',
    }

    # 12. smallvec 1.13.1 vs 1.13.2: sole non-test diff is SmallVec::insert panic!("index exceeds length").
    need(b'index exceeds length' not in node.data, 'unexpected smallvec::insert panic string in #115')
    witnesses['smallvec'] = {
        'absent_literal': 'index exceeds length',
        'meaning': 'SmallVec::insert panic string absent from #115 .rodata; sole 1.13.1 vs 1.13.2 non-test diff is uninstantiated',
    }

    # 13. alloy-sol-types 1.6.0 vs 1.6.1:
    #     1.6.1 added Error::InvalidEventSignatureHash (shifting Error::Other from tag 0xa -> 0xb and
    #     removing format! in invalid_event_signature_hash) and added trailing-topic rejection
    #     (`if iter.next().is_some() { return Err(length_mismatch()); }`) in TopicList::detokenize.
    #     In #115, both the 3-topic Transfer event decoder (0x3897340) and 2-topic decoder (0x38bf120)
    #     emit `cmp $N; jb; jne`, store tag 0xb for Error::Other ("topic list length mismatch" at 0x79ebef),
    #     and store tag 0x7 for Error::InvalidEventSignatureHash ("Transfer(address,address,uint256)" at 0x7a0bc4).
    for va, expected_hex, label in (
        (0x389734E, '4883fa030f82a00000000f859a000000', '3-topic exact length check (cmp $3; jb; jne)'),
        (0x38973F8, 'c6070b', 'Error::Other tag 0xb (1.6.1 shifted from 0xa)'),
        (0x389753D, 'c60707', 'Error::InvalidEventSignatureHash tag 0x7 (added in 1.6.1)'),
        (0x38BF17E, '4983fa020f82420100000f853c010000', '2-topic exact length check (cmp $2; jb; jne)'),
    ):
        got = node.read(va, len(expected_hex) // 2).hex()
        need(got == expected_hex, f'alloy-sol-types 1.6.1 witness mismatch at {hex(va)} ({label}): {got}')
    need(node.read(0x79EBEF, 26) == b'topic list length mismatch', 'alloy-sol-types topic mismatch literal changed')
    need(node.read(0x7A0BC4, 33) == b'Transfer(address,address,uint256)', 'alloy-sol-types Transfer literal changed')
    exclusions['alloy-sol-types'] = {
        '1.6.0': 'binary_witness:0x389734e,0x38973f8,0x389753d,0x38bf17e:alloy_sol_types_1.6.1_exact_topic_check_and_InvalidEventSignatureHash'
    }
    witnesses['alloy-sol-types'] = {
        'transfer_decoder_va': '0x3897340',
        'two_topic_decoder_va': '0x38bf120',
        'exact_topic_checks': ['0x389734e (cmp $3; jb; jne)', '0x38bf17e (cmp $2; jb; jne)'],
        'error_tags': {'InvalidEventSignatureHash': '0x7 at 0x389753d', 'Other': '0xb at 0x38973f8'},
        'meaning': 'TopicList::detokenize trailing-topic rejection and 12-variant Error enum (InvalidEventSignatureHash tag 0x7, Other tag 0xb) prove alloy-sol-types 1.6.1 and exclude 1.6.0; cascades to exclude alloy-primitives 1.6.0 (^1.6.1)',
    }

    # 14. futures-core 0.3.31 vs 0.3.32..0.3.34:
    #     0.3.31 AtomicWaker::take releases WAKING via `self.state.fetch_and(!WAKING, Release)`
    #     (`lock andq $-3`, f0 48 83 XX fd). 0.3.32..0.3.34 replaced it with `self.state.swap(WAITING, Release)`
    #     (`xor %ecx,%ecx; xchg %rcx, ...`). #115 emits `lock andq $-3` at 3 inlined AtomicWaker::wake sites.
    for va, expected_hex, label in (
        (0x14FBD14, 'f048836328fd', 'AtomicWaker::wake #1 lock andq $-3, 0x28(%rbx)'),
        (0x2E717A4, 'f048836158fd', 'AtomicWaker::wake #2 lock andq $-3, 0x58(%rcx)'),
        (0x2E72F34, 'f048836128fd', 'AtomicWaker::wake #3 lock andq $-3, 0x28(%rcx)'),
    ):
        got = node.read(va, len(expected_hex) // 2).hex()
        need(got == expected_hex, f'futures-core 0.3.31 witness mismatch at {hex(va)} ({label}): {got}')
    exclusions['futures-core'] = {
        v: 'binary_witness:0x14fbd14,0x2e717a4,0x2e72f34:AtomicWaker_take_fetch_and_not_WAKING'
        for v in ('0.3.32', '0.3.33', '0.3.34')
    }
    witnesses['futures-core'] = {
        'atomic_waker_release_vas': ['0x14fbd14', '0x2e717a4', '0x2e72f34'],
        'instruction': 'lock andq $-3, disp(%reg) (fetch_and(!WAKING, Release))',
        'meaning': 'AtomicWaker::take releases WAKING with fetch_and(!WAKING, Release) (0.3.31) rather than swap(WAITING, Release) (0.3.32..0.3.34), proving futures-core 0.3.31 exact',
    }

    # 15. serde_path_to_error 0.1.12..0.1.15 vs 0.1.16..0.1.19:
    #     0.1.16 introduced `impl Display for Segment` (0x5c5f130, 168 B) and refactored Path::fmt (0x5c5f3e0)
    #     to emit `formatter.write_str(separator)?` followed by `write!(formatter, "{}", segment)?`.
    #     0.1.16..0.1.19 have zero non-doc/non-lint code diff.
    seg_fmt_sha = 'b731b036dda3ca8bbc5d55facf492ff43fbbb74e567fd7e186b6e23ed60990ea'
    need(sha(node.read(0x5C5F130, 168)) == seg_fmt_sha, 'serde_path_to_error Segment::fmt digest mismatch at 0x5c5f130')
    need(node.read(0x5C5F427, 7).hex() == '4c8d2502fdffff', 'Path::fmt lea Segment::fmt mismatch at 0x5c5f427')
    need(node.read(0x5C5F4A3, 7).hex() == '488d35927acefa', 'Path::fmt lea "." separator mismatch at 0x5c5f4a3')
    need(node.read(0x946F3C, 2) == b'.?', 'serde_path_to_error ".?" literals mismatch at 0x946f3c')
    exclusions['serde_path_to_error'] = {
        v: 'binary_witness:0x5c5f130,0x5c5f3e0:serde_path_to_error_0.1.16+_Segment_Display_and_Path_fmt'
        for v in ('0.1.12', '0.1.13', '0.1.14', '0.1.15')
    }
    witnesses['serde_path_to_error'] = {
        'segment_fmt_va': '0x5c5f130..0x5c5f1d8',
        'segment_fmt_sha256': seg_fmt_sha,
        'path_fmt_va': '0x5c5f3e0',
        'separator_literals_va': '0x946f3c',
        'meaning': 'Path::fmt calls standalone Segment::fmt (0x5c5f130) added in 0.1.16, excluding 0.1.12..0.1.15; 0.1.16..0.1.19 differ only in doc/clippy attributes',
    }

    # 16. secp256k1 0.31.0 vs 0.31.1: all 4 diffed cfg(feature="serde") visitor strings absent from #115.
    secp_lits = (
        b'raw 32 bytes SharedSecret',
        b'raw 32 bytes SecretKey',
        b'33 bytes compressed public key',
        b'raw 64 bytes schnorr signature',
    )
    for lit in secp_lits:
        need(lit not in node.data, f'unexpected secp256k1 serde literal in #115: {lit!r}')
    witnesses['secp256k1'] = {
        'absent_literals': [s.decode() for s in secp_lits],
        'meaning': 'All 4 secp256k1 0.31.0 vs 0.31.1 diffed serde visitor strings are absent from #115; remaining diffs are #[deprecated] notes and unit tests',
    }

    # 17. openssl 0.10.70..0.10.73: all diffed OpenSSL C symbols and pkey::Id::Debug strings absent from #115.
    ossl_syms = (
        b'EVP_rc2_cbc', b'EVP_rc2_40_cbc', b'PKCS12_create',
        b'EVP_MD_fetch', b'EVP_CIPHER_fetch', b'EVP_PKEY_get_base_id', b'EVP_PKEY_base_id',
    )
    ossl_pkey_lits = (b'RSA-PSS', b'ECDSA', b'ED25519', b'DHX', b'HKDF', b'CMAC', b'SM2', b'POLY1305', b'SIPHASH')
    for sym in ossl_syms:
        need(sym not in node.data, f'unexpected openssl C symbol in #115: {sym!r}')
    for lit in ossl_pkey_lits:
        need(lit not in node.data, f'unexpected openssl pkey::Id::Debug literal in #115: {lit!r}')
    witnesses['openssl'] = {
        'absent_symbols': [s.decode() for s in ossl_syms],
        'absent_pkey_debug_literals': [s.decode() for s in ossl_pkey_lits],
        'meaning': 'All diffed OpenSSL 3.0 functions across 0.10.70..0.10.73 are unlinked in #115; remaining diffs are cfg(awslc)/cfg(boringssl)/docs/tests',
    }

    # 18. httpdate 1.0.2..1.0.4: only HttpDate::fmt is linked (0x61a79d); all RFC 850 parse prefixes absent.
    need(node.read(0x61A79D, 24) == b'00     0000 00:00:00 GMT', 'httpdate fmt buffer mismatch at 0x61a79d')
    rfc850_lits = (b'Monday, ', b'Tuesday, ', b'Wednesday, ', b'Thursday, ', b'Friday, ', b'Saturday, ', b'Sunday, ')
    for lit in rfc850_lits:
        need(lit not in node.data, f'unexpected httpdate parse_rfc850_date literal in #115: {lit!r}')
    witnesses['httpdate'] = {
        'fmt_buffer_va': '0x61a79d',
        'absent_rfc850_prefixes': [s.decode() for s in rfc850_lits],
        'meaning': 'parse_rfc850_date (sole 1.0.3->1.0.4 diff) is unlinked in #115; 1.0.2->1.0.3 only removes redundant `as u8` casts on u8 fields',
    }

    # 19. memchr 2.7.3..2.8.2: memmem/packedpair absent from #115; x86_64 sse2 memchr code unchanged.
    for lit in (b'z_vendor/memchr/src/memmem', b'z_vendor/memchr/src/arch/all/packedpair', b'z_vendor/memchr/src/arch/generic/packedpair'):
        need(lit not in node.data, f'unexpected memchr memmem/packedpair path in #115: {lit!r}')
    witnesses['memchr'] = {
        'absent_paths': ['z_vendor/memchr/src/memmem', 'z_vendor/memchr/src/arch/all/packedpair', 'z_vendor/memchr/src/arch/generic/packedpair'],
        'meaning': 'memmem/packedpair absent from #115, arch::all::memchr is cfg(not(target_feature = "sse2")) on x86_64, vector.rs diff is big-endian NEON only',
    }

    # 20. primitive-types 0.12.1 vs 0.12.2: json-schema absent and U256::to_f64_lossy unlinked.
    need(b'0xPrefixedHexString' not in node.data, 'unexpected primitive-types json-schema literal in #115')
    need(struct.pack('<Q', 0x47F0000000000000) not in node.raw('.rodata'),
         'unexpected primitive-types 0.12.1 2^128 f64 constant in #115 .rodata')
    witnesses['primitive-types'] = {
        'absent_json_schema_literal': '0xPrefixedHexString',
        'absent_rodata_f64_2_pow_128': '0x47f0000000000000',
        'meaning': 'json-schema feature absent and U256::to_f64_lossy unlinked in #115, making 0.12.1 and 0.12.2 indistinguishable',
    }

    # 21. httparse 1.9.0..1.9.2 vs 1.9.4 vs 1.9.5:
    #     1.9.4 changed avx2::match_uri_vectored / match_header_value_vectored from fn(&[u8]) -> usize to
    #     in-place fn(&mut Bytes) (excluding 1.9.0..1.9.2), while still tail-calling sse42 for <32 B
    #     (0x2e5725e -> 0x2e57320 and 0x2e57302 -> 0x2e574c0). 1.9.5 replaced both sse42 fallbacks with swar.
    for va, expected_hex, label in (
        (0x2E5724D, '48894f10', 'avx2::match_uri_vectored in-place Bytes.cursor store'),
        (0x2E5725E, 'e9bd000000', 'avx2::match_uri_vectored tail-call to sse42 (0x2e57320)'),
        (0x2E57302, 'e9b9010000', 'avx2::match_header_value_vectored tail-call to sse42 (0x2e574c0)'),
        (0x2E57362, 'f20ff021660f6fe8660f3800ec', 'sse42::match_uri_vectored 16-byte lddqu+pshufb'),
    ):
        got = node.read(va, len(expected_hex) // 2).hex()
        need(got == expected_hex, f'httparse 1.9.4 witness mismatch at {hex(va)} ({label}): {got}')
    exclusions['httparse'] = {
        v: 'binary_witness:0x2e5724d,0x2e5725e,0x2e57302:httparse_1.9.4_inplace_Bytes_and_avx2_to_sse42_fallback'
        for v in ('1.9.0', '1.9.1', '1.9.2', '1.9.5')
    }
    witnesses['httparse'] = {
        'avx2_match_uri_va': '0x2e571e0..0x2e57273',
        'avx2_match_header_value_va': '0x2e57280..0x2e57317',
        'sse42_fallbacks': ['0x2e5725e->0x2e57320', '0x2e57302->0x2e574c0'],
        'meaning': 'In-place Bytes.cursor mutation excludes 1.9.0..1.9.2 and avx2->sse42 fallbacks exclude 1.9.5 (which switched to swar), proving httparse 1.9.4 exact',
    }

    # 22. mio 1.2.0 vs 1.2.1..1.2.6:
    #     1.2.1 changed epoll Selector::select timeout from `as c_int` to `c_int::try_from(...).unwrap_or(c_int::MAX)`.
    #     #115 0x5ceedd0..0x5ceedfc clamps to 0x7fffffff directly before calling epoll_wait@GLIBC_2.3.2 (GOT 0x64eb060).
    #     1.2.1..1.2.6 differ on Linux x86-64 only in docs, foreign-OS cfgs, and UDS (absent from #115).
    need(node.read(0x5CEEDD0, 27).hex() == '4881f9ffffff7fb8ffffff7f480f42c14885d2b9ffffff7f0f44c8',
         'mio 1.2.1+ epoll_wait i32::MAX clamp mismatch at 0x5ceedd0')
    need(node.read(0x5CEEDFC, 6).hex() == 'ff155ec27f00', 'mio call *epoll_wait@GOTPCREL mismatch at 0x5ceedfc')
    need(node.relocations().get(0x64EB060) == (6, 'epoll_wait', 0), 'epoll_wait GOT reloc mismatch at 0x64eb060')
    for uds_lit in (b'z_vendor/mio/src/net/uds', b'z_vendor/mio/src/sys/unix/uds', b'z_vendor/tokio/src/net/unix', b'UnixListener', b'UnixDatagram'):
        need(uds_lit not in node.data, f'unexpected UDS literal in #115: {uds_lit!r}')
    exclusions['mio'] = {
        '1.2.0': 'binary_witness:0x5ceedd0..0x5ceedfc:mio_1.2.1+_epoll_wait_i32_MAX_timeout_clamp'
    }
    witnesses['mio'] = {
        'epoll_clamp_va': '0x5ceedd0..0x5ceedeb',
        'epoll_wait_call_va': '0x5ceedfc',
        'epoll_wait_got_va': '0x64eb060',
        'meaning': 'epoll_wait timeout i32::MAX clamp excludes 1.2.0; absence of mio/tokio UDS paths makes 1.2.1..1.2.6 indistinguishable on Linux x86-64',
    }

    # 23. parking_lot_core 0.9.4..0.9.12: deadlock_detection absent from #115; remaining Linux x86-64 diffs are codegen-identical or unused.
    for lit in (b'DeadlockedThread', b'parking_lot_core::parking_lot::deadlock'):
        need(lit not in node.data, f'unexpected parking_lot_core deadlock_detection literal in #115: {lit!r}')
    witnesses['parking_lot_core'] = {
        'absent_literals': ['DeadlockedThread', 'parking_lot_core::parking_lot::deadlock'],
        'meaning': 'deadlock_detection feature absent (neutralizing 0.9.11->0.9.12), timespec literal vs mem::zeroed() (0.9.4->0.9.5) compiles byte-identically under rustc 1.95.0 -O, all other diffs are non-Linux/docs/tests',
    }

    # 24. sha2 0.10.0..0.10.9: sole K64X2 SHA-512 table (0x4575e0) is called only by sha2-0.9.9 (0x5c63250/0x5c63eb0);
    #     z_vendor/sha2/src/sha512, soft_compact, and SHA-256/SHA-512 OID DER bytes are absent from #115.
    k64x2_head = struct.pack('<4Q', 0x428A2F98D728AE22, 0x7137449123EF65CD, 0x428A2F98D728AE22, 0x7137449123EF65CD)
    need(node.raw('.rodata').count(k64x2_head) == 1, 'unexpected K64X2 copy count in #115 .rodata')
    need(node.read(0x4575E0, 32) == k64x2_head, 'K64X2 table mismatch at 0x4575e0')
    need(node.read(0x5C637B5, 8).hex() == 'c5b5d40d233e7ffa', 'sha2-0.9.9 vpaddq K64X2 mismatch at 0x5c637b5')
    for lit in (b'z_vendor/sha2/src/sha512', b'soft_compact', bytes.fromhex('608648016503040201'), bytes.fromhex('608648016503040203')):
        need(lit not in node.data, f'unexpected sha2 0.10.x sha512/oid/compact literal in #115: {lit!r}')
    witnesses['sha2'] = {
        'sole_k64x2_va': '0x4575e0',
        'sole_k64x2_owner_va': '0x5c637b5 (sha2-0.9.9)',
        'absent_sha2_010_features': ['sha512', 'oid', 'force-soft-compact'],
        'meaning': 'Only sha2-0.9.9 links SHA-512 K64X2; sha2 0.10.x links SHA-256 only without oid/force-soft-compact, leaving zero x86-64 code diff across 0.10.0..0.10.9',
    }

    # 25. alloy-trie 0.9.5..0.9.8: HashBuilder::update Vec<RlpNode> grows with align=1, size=0x22 (34B) at 0x142489a
    #     and initializes RlpNode::default() via 1-byte movb $0 at stride 0x22 (0x14239f0, 0x1423a30),
    #     matching 0.9.5+ RlpNode{len:u8, buf:[MaybeUninit<u8>;33]} and excluding 0.9.3/0.9.4 ArrayVec<u8,33> (36B, align 4).
    need(node.read(0x142489A, 11).hex() == 'b90100000041b822000000', 'alloy-trie RlpNode(align=1,size=34) grow_amortized mismatch at 0x142489a')
    need(node.read(0x14239F0, 10).hex() == 'c6060048ffc74883c622', 'alloy-trie RlpNode default stride-0x22 loop mismatch at 0x14239f0')
    need(node.read(0x1423A30, 15).hex() == 'c60100c6412200c6414400c6416600', 'alloy-trie RlpNode unrolled 4x stride-0x22 zeroing mismatch at 0x1423a30')
    for lit in (b'alloy-trie/src/account.rs', b'account_extension', b'alloy-trie/src/proof/verify.rs', b'ProofVerificationError', b'ValueMismatch'):
        need(lit not in node.data, f'unexpected alloy-trie account/proof-verify literal in #115: {lit!r}')
    exclusions['alloy-trie'] = {
        v: 'binary_witness:0x142489a,0x14239f0:RlpNode_0.9.5+_size34_align1'
        for v in ('0.9.3', '0.9.4')
    }
    witnesses['alloy-trie'] = {
        'grow_amortized_va': '0x142489a',
        'default_loop_va': '0x14239f0',
        'unrolled_default_va': '0x1423a30',
        'meaning': 'Vec<RlpNode> uses align=1, size=0x22 (34B) and 1-byte movb $0 len init introduced in 0.9.5 (excluding 0.9.3/0.9.4 36B align-4 ArrayVec); account-ext and proof/verify.rs are absent, making 0.9.5..0.9.8 indistinguishable on Linux x86-64',
    }

    # 26. lru 0.16.2..0.16.4: #115 lru::LruCache::put (0x24a6165 -> 0x6431418 lru/src/lib.rs:404:54) calls 0x2502130 at 0x24a614e,
    #     whose overflow panic at 0x250225b references 0x6431990 (z_vendor/hashbrown-0.16.1/src/raw/mod.rs:91:9).
    #     Excludes 0.16.1 (hashbrown ^0.15.2) and 0.17.0..0.18.2 (hashbrown ^0.17.0).
    need(node.read(0x24A614E, 5).hex() == 'e8ddbf0500', 'lru map.insert call 0x2502130 mismatch at 0x24a614e')
    need(node.read(0x24A6165, 7).hex() == '488d3dacb2f803', 'lru Location 0x6431418 lea mismatch at 0x24a6165')
    need(node.read(0x250225B, 7).hex() == '488d3d2ef7f203', 'hashbrown-0.16.1 Location 0x6431990 lea mismatch at 0x250225b')
    rels = node.relocations()
    for dva, expected_suffix in (
        (0x6431418, b'z_vendor/lru/src/lib.rs'),
        (0x6431990, b'z_vendor/hashbrown-0.16.1/src/raw/mod.rs'),
    ):
        _, _, pva = rels[dva]
        _, plen, _, _ = struct.unpack('<QQII', node.read(dva, 24))
        need(node.read(pva, plen).endswith(expected_suffix), f'unexpected Location path at {hex(dva)}')
    exclusions['lru'] = {
        v: 'binary_witness:0x24a614e->0x2502130->0x6431990:hashbrown-0.16.1_requires_lru_0.16.2..0.16.4'
        for v in ('0.16.1', '0.17.0', '0.18.0', '0.18.1', '0.18.2')
    }
    witnesses['lru'] = {
        'lru_put_call_va': '0x24a614e',
        'hashbrown_insert_va': '0x2502130',
        'lru_location_va': '0x6431418',
        'hashbrown_location_va': '0x6431990',
        'meaning': 'lru::LruCache::put calls hashbrown-0.16.1 directly, excluding 0.16.1 (^0.15.2) and 0.17.0..0.18.2 (^0.17.0); 0.16.2..0.16.4 are codegen-identical on Linux x86-64',
    }

    # 27. arc-swap 1.7.0..1.9.4: weak and rwlock-strategy features absent from #115; for TAG=0 (Arc/Option<Arc>),
    #     Debt::encode/check_tag fold out and Relaxed/Acquire/Release->SeqCst atomic loads/CAS are identical on x86-64.
    for lit in (b'Pointer not aligned enough for RefCnt::TAG', b'arc-swap/src/weak.rs', b'arc-swap/src/strategy/rw_lock.rs'):
        need(lit not in node.data, f'unexpected arc-swap weak/rwlock literal in #115: {lit!r}')
    witnesses['arc-swap'] = {
        'absent_literals': ['Pointer not aligned enough for RefCnt::TAG', 'arc-swap/src/weak.rs', 'arc-swap/src/strategy/rw_lock.rs'],
        'meaning': 'weak and rwlock-strategy are absent; for TAG=0 (Arc/Option<Arc>), all 1.7.0..1.9.4 debt/strategy changes fold to identical x86-64 mov/lock cmpxchg',
    }

    # 28. socket2 0.6.3..0.6.7: AF_UNIX pathname helpers (src/sys/unix.rs, src/sockaddr.rs) absent from #115;
    #     all other Linux x86-64 diffs are purely additive or codegen-identical.
    for lit in (b'socket2/src/sys/unix.rs', b'socket2/src/sockaddr.rs'):
        need(lit not in node.data, f'unexpected socket2 unix/sockaddr literal in #115: {lit!r}')
    witnesses['socket2'] = {
        'absent_literals': ['socket2/src/sys/unix.rs', 'socket2/src/sockaddr.rs'],
        'meaning': 'AF_UNIX pathname helpers are absent from #115; remaining Linux x86-64 diffs across 0.6.3..0.6.7 are purely additive (AF_IUCV/min_ttl/as_mut_ptr/Send) or codegen-identical (MsgHdr::with_addr)',
    }

    # 29. alloy-eips 2.3.0..2.4.2: kzg, eip7594/sidecar.rs, eip7910, and eip8282 are all absent from #115.
    for lit in (
        b'BEACON_ROOTS', b'BUILDER_DEPOSIT_CONTRACT', b'eip7910', b'eip8282', b'eip7594', b'sidecar.rs', b'c_kzg',
        bytes.fromhex('0000bff46984e3725691fa540a8c7589300d8282'),
        bytes.fromhex('000064d678505ad48f8ccb093bc65613800e8282'),
    ):
        need(lit not in node.data, f'unexpected alloy-eips kzg/7594/7910/8282 literal in #115: {lit!r}')
    witnesses['alloy-eips'] = {
        'absent_modules_and_features': ['kzg (c_kzg)', 'eip7594/sidecar.rs', 'eip7910', 'eip8282'],
        'meaning': 'eip2718/eip7685 diffs are doc-only, kzg is absent, and eip7594/eip7910/eip8282 modules are unlinked in #115, making 2.3.0..2.4.2 indistinguishable on Linux x86-64',
    }

    # 30. const-oid 0.9.0..0.9.6: all 4 Locations live solely in the 2 functions at 0x167b8a0..0x167bb80 (715 B),
    #     already proven byte-identical across 0.9.0..0.9.6; db/encoder/parser/error modules are absent from #115.
    for dva, expected_suffix in (
        (0x6407680, b'z_vendor/const-oid/src/arcs.rs'),
        (0x6407698, b'z_vendor/const-oid/src/lib.rs'),
        (0x64076B0, b'z_vendor/const-oid/src/arcs.rs'),
        (0x64076C8, b'z_vendor/const-oid/src/arcs.rs'),
    ):
        _, _, pva = rels[dva]
        _, plen, _, _ = struct.unpack('<QQII', node.read(dva, 24))
        need(node.read(pva, plen).endswith(expected_suffix), f'unexpected const-oid Location path at {hex(dva)}')
    for lit in (b'const-oid/src/db.rs', b'const-oid/src/encoder.rs', b'const-oid/src/parser.rs', b'const-oid/src/error.rs', b'malformed OID', b'arc too big', b'trailing base128'):
        need(lit not in node.data, f'unexpected const-oid db/encoder/parser/error literal in #115: {lit!r}')
    witnesses['const-oid'] = {
        'descriptor_vas': ['0x6407680', '0x6407698', '0x64076b0', '0x64076c8'],
        'absent_modules': ['db.rs', 'encoder.rs', 'parser.rs', 'error.rs'],
        'meaning': 'All 4 descriptors belong solely to the 2 functions at 0x167b8a0..0x167bb80 (715 B, byte-identical across 0.9.0..0.9.6); db/encoder/parser/error modules are absent from #115',
    }

    # 31. jsonrpsee-core 0.25.0..0.26.1 (excluding 0.26.2): #115 prepare_error at 0x2e38869..0x2e38a65 calls
    #     serde_json::from_slice::<InvalidRequest> (0x1d782c0 -> 0x1f91a70 checking '['/'{') directly without
    #     0.26.2's &RawValue / starts_with('{') pre-check; subscription.rs and middleware/RpcLogger are absent.
    need(node.read(0x2E38869, 18).hex() == '488d7c2420488b7424184889eae845faf3fe', 'jsonrpsee-core prepare_error call 0x1d782c0 mismatch at 0x2e38869')
    need(node.read(0x2E38885, 18).hex() == '488b442420498d4f034839c80f8538010000', 'jsonrpsee-core prepare_error Ok/Err branch mismatch at 0x2e38885')
    need(node.read(0x2E3890F, 7).hex() == '488d0571de7dfd' and node.read(0x616787, 11) == b'Parse error', 'jsonrpsee-core Parse error branch mismatch at 0x2e3890f')
    need(node.read(0x2E38A5E, 7).hex() == '488d052ddd7dfd' and node.read(0x616792, 15) == b'Invalid request', 'jsonrpsee-core Invalid request branch mismatch at 0x2e38a5e')
    need(node.read(0x1F91AEF, 17).hex() == '83fe5b0f840202000083fe7b0f854b0500', 'InvalidRequest::deserialize [/{{ check mismatch at 0x1f91aef')
    for lit in (b'jsonrpsee-core/src/server/subscription.rs', b'jsonrpsee-core/src/middleware/', b'SubscriptionId', b'SubscriptionPermit', b'unsubscribe'):
        need(lit not in node.data, f'unexpected jsonrpsee-core subscription/middleware literal in #115: {lit!r}')
    exclusions['jsonrpsee-core'] = {
        '0.26.2': 'binary_witness:0x2e38869..0x2e38a65:prepare_error_direct_InvalidRequest_no_RawValue_check'
    }
    witnesses['jsonrpsee-core'] = {
        'prepare_error_call_va': '0x2e38869',
        'invalid_request_deser_va': '0x1d782c0',
        'parse_error_va': '0x2e3890f',
        'invalid_request_va': '0x2e38a5e',
        'meaning': 'prepare_error calls serde_json::from_slice::<InvalidRequest> directly with no &RawValue / starts_with(\'{\') check (excluding 0.26.2); subscription.rs and middleware/RpcLogger are absent, making 0.25.0..0.26.1 indistinguishable on Linux x86-64',
    }

    # 32. alloy-evm 0.37.0..0.37.1: sole #115 file alloy-evm/src/eth/env.rs is identical across both releases;
    #     all 5 changed files and EvmInternals/BlockEnvironment/PrecompilesMap/EthBlockExecutor are absent.
    for lit in (
        b'alloy-evm/src/precompiles.rs', b'alloy-evm/src/traits.rs', b'alloy-evm/src/eth/block.rs',
        b'alloy-evm/src/env.rs', b'alloy-evm/src/evm.rs',
        b'EvmInternals', b'BlockEnvironment', b'PrecompilesMap', b'EthBlockExecutor', b'DynPrecompile',
    ):
        need(lit not in node.data, f'unexpected alloy-evm 0.37.0/0.37.1 diff literal in #115: {lit!r}')
    witnesses['alloy-evm'] = {
        'absent_modules_and_types': ['src/precompiles.rs', 'src/traits.rs', 'src/eth/block.rs', 'src/env.rs', 'src/evm.rs', 'EvmInternals', 'BlockEnvironment'],
        'meaning': 'Only alloy-evm/src/eth/env.rs (identical across 0.37.0/0.37.1) appears in #115; all 5 diffed files and EvmInternals/BlockEnvironment are absent',
    }

    # 33. arrayvec 0.7.4, 0.7.6..0.7.9: arrayvec/src/arrayvec.rs and cfg(feature="borsh") are absent from #115;
    #     in src/array_string.rs, #[repr(C)] matches x86-64 #[repr(Rust)] alignment-sorted layout and all other diffs are additive or identical.
    for lit in (b'arrayvec/src/arrayvec.rs', b'ArrayVec: largest supported capacity', b'Expected a string no more than'):
        need(lit not in node.data, f'unexpected arrayvec arrayvec.rs/borsh literal in #115: {lit!r}')
    witnesses['arrayvec'] = {
        'absent_literals': ['arrayvec/src/arrayvec.rs', 'ArrayVec: largest supported capacity', 'Expected a string no more than'],
        'meaning': 'Only array_string.rs appears in #115; borsh and arrayvec.rs are absent, and array_string.rs layout/pop diffs compile identically on Linux x86-64',
    }

    # 34. ethers-core 2.0.14 exact: #115 0x16a2462..0x16a2484 asserts pubkey.len() == 64 (0x459bd0) with message
    #     "raw public key must be 64 bytes" (0x47be09) at Location 0x6408f68 (src/utils/mod.rs:406:5).
    #     Only 2.0.14 places that assert_eq! at line 406 (2.0.1-alpha.1..2.0.10 place to_checksum/doc comments there).
    need(node.read(0x16A2462, 34).hex() == '488d156777dbfe488d0d9999ddfe4c8d0df16ad604488d74240841b83f00000031ff',
         'ethers-core 2.0.14 assert_eq!(pubkey.len(), 64) mismatch at 0x16a2462')
    need(node.read(0x459BD0, 8).hex() == '4000000000000000', 'ethers-core expected len=64 constant mismatch at 0x459bd0')
    need(node.read(0x47BE09, 31) == b'raw public key must be 64 bytes', 'ethers-core assert message mismatch at 0x47be09')
    _, _, ec_pva = rels[0x6408F68]
    _, ec_plen, ec_line, ec_col = struct.unpack('<QQII', node.read(0x6408F68, 24))
    need(node.read(ec_pva, ec_plen).endswith(b'z_vendor/ethers-core/src/utils/mod.rs') and (ec_line, ec_col) == (406, 5),
         'ethers-core Location 0x6408f68 mismatch')
    exclusions['ethers-core'] = {
        v: 'binary_witness:0x16a2462,0x47be09,0x6408f68:raw_public_key_to_address_assert_eq_64_only_at_line_406_in_2.0.14'
        for v in ('2.0.1-alpha.1', '2.0.1', '2.0.2', '2.0.4', '2.0.5', '2.0.6', '2.0.7', '2.0.8', '2.0.9', '2.0.10')
    }
    witnesses['ethers-core'] = {
        'assert_site_va': '0x16a2462..0x16a2484',
        'location_va': '0x6408f68',
        'message_va': '0x47be09',
        'meaning': 'Only ethers-core 2.0.14 places assert_eq!(pubkey.len(), 64, "raw public key must be 64 bytes") at src/utils/mod.rs:406:5, proving 2.0.14 exact',
    }

    # 35. anyhow 1.0.80..1.0.86 (excluding 1.0.101): #115 0x1456897 executes call *0x28(%rax) (ErrorVTable.object_backtrace
    #     at offset +0x28, 5 slots before object_backtrace) and 0x1456a3e calls expect("backtrace capture failed") (0x45b6b2)
    #     with Location 0x63f7258 (src/error.rs:939:14). 1.0.101 added object_reallocate_boxed (shifting object_backtrace to +0x30
    #     and moving line 939 into struct ErrorImpl). 1.0.80..1.0.86 have zero runtime code diff.
    need(node.read(0x1456891, 18).hex() == '498b074c89ffff50284885c00f849b010000',
         'anyhow ErrorVTable object_backtrace +0x28 call mismatch at 0x1456891')
    need(node.read(0x1456A3E, 19).hex() == '488d3d6d4c00ff488d150c08fa04be18000000',
         'anyhow expect("backtrace capture failed") mismatch at 0x1456a3e')
    need(node.read(0x45B6B2, 24) == b'backtrace capture failed', 'anyhow panic message mismatch at 0x45b6b2')
    exclusions['anyhow'] = {
        '1.0.101': 'binary_witness:0x1456897,0x1456a3e:ErrorVTable_object_backtrace_at_0x28_and_expect_at_line_939'
    }
    witnesses['anyhow'] = {
        'vtable_call_va': '0x1456897',
        'vtable_offset': '0x28',
        'expect_va': '0x1456a3e',
        'location_va': '0x63f7258',
        'meaning': 'object_backtrace at vtable +0x28 (no object_reallocate_boxed) and expect("backtrace capture failed") at error.rs:939 exclude 1.0.101; 1.0.80..1.0.86 have zero runtime code diff',
    }

    # 36. alloy-rpc-types-eth 2.0.0..2.3.0: request.rs::build_typed_simulate_transaction ("Transaction is not buildable")
    #     is absent from #115; all other diffs across 2.0.0..2.3.0 are docs, tests, match->?, or default type param L=RpcLog.
    need(b'Transaction is not buildable' not in node.data, 'unexpected alloy-rpc-types-eth simulate literal in #115')
    witnesses['alloy-rpc-types-eth'] = {
        'absent_literals': ['Transaction is not buildable'],
        'meaning': 'build_typed_simulate_transaction is absent; all other 2.0.0..2.3.0 diffs are docs, unit tests, identical MIR (match->?), or default type param L=RpcLog',
    }

    # 37. axum-extra 0.4.0-rc.1..0.8.0: sole #115 file src/extract/with_rejection.rs has 0 diff lines across all 16 releases;
    #     all 13 other axum-extra module/rejection strings are absent from #115.
    for lit in (
        b'TypedHeaderRejection', b'FormRejection', b'QueryRejection', b'ProtobufRejection',
        b'CookieJar', b'HostRejection', b'SchemeRejection',
        b'axum_extra::extract::cookie', b'axum_extra::extract::host',
        b'axum_extra::routing', b'axum_extra::response', b'axum_extra::middleware', b'axum_extra::typed_header',
    ):
        need(lit not in node.data, f'unexpected axum-extra module/rejection literal in #115: {lit!r}')
    witnesses['axum-extra'] = {
        'sole_file_zero_diff': 'src/extract/with_rejection.rs',
        'absent_module_count': 13,
        'meaning': 'Only with_rejection.rs appears in #115 (0 diff lines across 0.4.0-rc.1..0.8.0); all 13 other axum-extra module/rejection strings are absent',
    }

    # 38-39. alloy-primitives 1.6.1 exact:
    #     (38) Excluding 1.8.0/1.8.1: #115 BytesVisitor::visit_seq on serde::__private::de::Content::Seq at
    #          0x3efa2de..0x3efa307 (called at 0x3b54ba0 inside ContentDeserializer referencing BytesVisitor
    #          Expected vtable 0x647af20 -> 0x3f14790 -> 0x45a698) passes r15 = (end - ptr) >> 5 directly to
    #          __rust_alloc without 1.8.0's MAX_PREALLOC = 1024*1024 clamp.
    #     (39) Excluding 1.7.0..1.7.3: 1.7.0 replaced #[derive(Ord)] on FixedBytes<N> (which lowers to memcmp)
    #          with cmp_bytes_unrolled (bswap u64 chunks, zero memcmp calls for N <= 32, including B256).
    #          In #115, alloy_trie::root::storage_root_unhashed (0x144b500..0x144bc38, sorting Vec<(B256, U256)>
    #          by key) calls ipnsort (0x144c230..0x144c3b8) via GOT 0x64dfb68 at 0x144bba7; both ipnsort
    #          (0x144c253) and quicksort (0x144c50a in 0x144c3c0..0x144ca99) call memcmp@GOT (0x64dfb50)
    #          with edx = 0x20 (32 bytes), matching 1.6.1's #[derive(Ord)] and excluding 1.7.0..1.7.3.
    need(node.read(0x45A698, 84) == b'a variable number of bytes represented as a hex string, an array of u8, or raw bytes',
         'alloy-primitives BytesVisitor expecting string mismatch at 0x45a698')
    need(node.read(0x3F14790, 25).hex() == '488b3e488b4608488b4018488d35f65e54fcba54000000ffe0',
         'alloy-primitives BytesVisitor::expecting mismatch at 0x3f14790')
    need(rels.get(0x647AF38) == (8, '', 0x3F14790), 'alloy-primitives BytesVisitor vtable reloc mismatch at 0x647af38')
    need(node.read(0x3B54B96, 15).hex() == '488d7c2460488d742410e82b573a00',
         'alloy-primitives Content::Seq call to BytesVisitor::visit_seq mismatch at 0x3b54b96')
    need(node.read(0x3EFA2DE, 41).hex() == '488b5e08488b6e184989ef4929df0f84540100004989f648897c241849c1ef054c89ffff1579515e02',
         'alloy-primitives BytesVisitor::visit_seq unbounded alloc mismatch at 0x3efa2de')
    sru_sha = 'a4117a0c3acc89ec22026e4eaf543701f4877c415ea5b9365f985a5748bf1099'
    ipn_sha = '9dea49ca086227d75412342c78dcc3d519c58ea6944e95cb03fc5a6eae0f44c7'
    qsort_sha = '56bc25dff13f3c091c4d52f7afafb124539410a00a85bb3342bcab44eff90aa3'
    need(sha(node.read(0x144B500, 1848)) == sru_sha, 'alloy_trie::root::storage_root_unhashed digest mismatch at 0x144b500')
    need(node.read(0x144BBA7, 6).hex() == 'ff15bb3f0905', 'storage_root_unhashed ipnsort GOT call mismatch at 0x144bba7')
    need(rels.get(0x64DFB68) == (8, '', 0x144C230), 'ipnsort GOT reloc mismatch at 0x64dfb68')
    need(rels.get(0x64DFB50) == (6, 'memcmp', 0), 'memcmp GOT reloc mismatch at 0x64dfb50')
    need(sha(node.read(0x144C230, 392)) == ipn_sha, 'B256 ipnsort digest mismatch at 0x144c230')
    need(node.read(0x144C253, 17).hex() == 'ba200000004c89e74c89f6ff15ec380905', 'B256 ipnsort memcmp(32) mismatch at 0x144c253')
    need(sha(node.read(0x144C3C0, 1753)) == qsort_sha, 'B256 quicksort digest mismatch at 0x144c3c0')
    need(node.read(0x144C50A, 17).hex() == 'ba200000004889df4889eeff1535360905', 'B256 quicksort memcmp(32) mismatch at 0x144c50a')
    exclusions['alloy-primitives'] = {
        '1.7.0': 'binary_witness:0x144b500,0x144c253,0x144c50a:alloy_trie_B256_sort_calls_memcmp_32_pre_1.7.0_cmp_bytes_unrolled',
        '1.7.1': 'binary_witness:0x144b500,0x144c253,0x144c50a:alloy_trie_B256_sort_calls_memcmp_32_pre_1.7.0_cmp_bytes_unrolled',
        '1.7.2': 'binary_witness:0x144b500,0x144c253,0x144c50a:alloy_trie_B256_sort_calls_memcmp_32_pre_1.7.0_cmp_bytes_unrolled',
        '1.7.3': 'binary_witness:0x144b500,0x144c253,0x144c50a:alloy_trie_B256_sort_calls_memcmp_32_pre_1.7.0_cmp_bytes_unrolled',
        '1.8.0': 'binary_witness:0x3efa2de..0x3efa307:BytesVisitor_visit_seq_unbounded_alloc_no_MAX_PREALLOC_1M_cap',
        '1.8.1': 'binary_witness:0x3efa2de..0x3efa307:BytesVisitor_visit_seq_unbounded_alloc_no_MAX_PREALLOC_1M_cap',
    }
    witnesses['alloy-primitives'] = {
        'visit_seq_alloc_va': '0x3efa2de..0x3efa307',
        'content_seq_call_va': '0x3b54ba0',
        'expecting_va': '0x3f14790',
        'expecting_str_va': '0x45a698',
        'storage_root_unhashed_va': '0x144b500..0x144bc38',
        'storage_root_unhashed_sha256': sru_sha,
        'b256_ipnsort_va': '0x144c230..0x144c3b8',
        'b256_ipnsort_memcmp_va': '0x144c253',
        'b256_quicksort_va': '0x144c3c0..0x144ca99',
        'b256_quicksort_memcmp_va': '0x144c50a',
        'memcmp_got_va': '0x64dfb50',
        'meaning': 'BytesVisitor::visit_seq passes unbounded (end - ptr) >> 5 to __rust_alloc (excluding 1.8.0/1.8.1), and alloy_trie::root::storage_root_unhashed B256 sort calls memcmp(..., 32) at 0x144c253/0x144c50a (excluding 1.7.0..1.7.3 cmp_bytes_unrolled), proving alloy-primitives 1.6.1 exact',
    }

    return exclusions, witnesses


def propagate_requirements(cands, requirements, single_dir_crates, dir_label):
    """Fixed-point dependency propagation over verified sparse-index requirements."""
    refused = {d: {} for d in cands}

    # Multi-directory sibling exclusion: unversioned dir cannot equal a sibling versioned dir's label.
    by_crate = {}
    for d in cands:
        m = VERSION_RE.fullmatch(d)
        c = m[1] if m else d
        by_crate.setdefault(c, []).append(d)
    for c, dirs in by_crate.items():
        if len(dirs) > 1:
            labels = {dir_label[d] for d in dirs if dir_label[d] is not None}
            for d in dirs:
                if dir_label[d] is None:
                    for v in list(cands[d]):
                        if v in labels:
                            cands[d].remove(v)
                            refused[d].setdefault(v, []).append(f'sibling_label:{c}-{v}')

    changed = True
    while changed:
        changed = False
        for req in requirements:
            kind = req['kind']
            parent = req['parent']
            child = req['crate']
            p_reqs = req['releases']
            if kind in ('required_by_parent', 'optional_present_in_graph', 'required_by_evidenced_feature'):
                active_p = [pv for pv in cands.get(parent, ()) if pv in p_reqs]
                if not active_p or child not in cands:
                    continue
                for cv in list(cands[child]):
                    if not any(matches_req(cv, p_reqs[pv]) for pv in active_p):
                        cands[child].remove(cv)
                        refused[child].setdefault(cv, []).append(parent)
                        changed = True
            elif kind in ('parent_filtered_by_child', 'parent_filtered_by_transitive_revm'):
                child_pool = cands.get(child, set())
                if not child_pool or parent not in cands:
                    continue
                for pv in list(cands[parent]):
                    if pv in p_reqs and not any(matches_req(cv, p_reqs[pv]) for cv in child_pool):
                        cands[parent].remove(pv)
                        refused[parent].setdefault(pv, []).append(child)
                        changed = True
    return refused


def derive(imported, serde):
    scores = json.loads((HERE / 'published.json').read_bytes())
    need(scores['target_sha256'] == TARGET, 'published target')
    need(scores.get('schema_version') == 2 and scores.get('total_crates_scored') == 131, 'published schema v2')
    node = scan.Node()
    need(sha(node.data) == TARGET, 'target digest')
    found = versions.positions(node)
    examples = descriptor_examples(node)
    roots = source_roots()
    serde_excluded = {r['crate']: r['excluded'] for r in serde_exclusions(serde)}
    bin_excl, bin_witnesses = verify_binary_refinements(node, found)

    # First pass: compute raw per-directory candidate sets from replayed + published (exhaustive!)
    dir_meta = {}
    cands = {}
    dir_label = {}
    single_dir_crates = {}
    crate_dirs = {}
    for name in sorted(found):
        m = VERSION_RE.fullmatch(name)
        crate, label = (m[1], m[2]) if m else (name, None)
        dir_label[name] = label
        crate_dirs.setdefault(crate, []).append(name)
    for crate, dirs in crate_dirs.items():
        if len(dirs) == 1 and dir_label[dirs[0]] is None:
            single_dir_crates[crate] = dirs[0]

    for name in sorted(found):
        pos = sorted(found[name])
        m = VERSION_RE.fullmatch(name)
        crate, label = (m[1], m[2]) if m else (name, None)
        tested, fits, sources_disagree = {}, set(), []
        for ver, dirs in sorted(roots.get(crate, {}).items()):
            counts = sorted({published.agreeing(published.directory_lines(d), pos, published.fits_line)
                             for d in dirs})
            tested[ver] = {'agreeing': counts[-1], 'sources': sorted(origin(d) for d in dirs)}
            if len(counts) > 1:
                sources_disagree.append(ver)
            if counts[-1] == len(pos):
                fits.add(ver)
        imp = imported['directories'][name]
        need(imp['positions'] == len(pos), f'imported position count differs: {name}')
        imp_fits = set(imp['releases'])
        contradictions = sorted(v for v in imp_fits if v in tested and v not in fits)
        pub = scores['crates'][name]
        need(pub['positions'] == len(pos), f'published position count differs: {name}')
        pub_fits = set(pub['fits'])
        need(pub_fits == set(pub['fitting_releases'].keys()), f'published fits keys mismatch: {name}')
        # Every replayed in-tree fit must also be a published fit (zero source-tree contradiction).
        need(fits <= pub_fits, f'replayed fit missing from exhaustive published fits: {name} {fits - pub_fits}')
        need(imp_fits <= pub_fits, f'imported fit missing from exhaustive published fits: {name} {imp_fits - pub_fits}')

        cand = set(pub_fits)
        cand -= set(serde_excluded.get(crate, ()))
        cand -= set(bin_excl.get(name, {}).keys())
        cand -= set(contradictions)
        if label is not None:
            cand &= {label}
        cands[name] = cand
        dir_meta[name] = (pos, crate, label, tested, fits, sources_disagree, imp, imp_fits, contradictions, pub)

    # A TypeId hashes the crate's version, features and dependency builds. It must agree with every other rule.
    builds = typeid_builds(set(found))
    typeid_excluded = {}
    for name, build in builds.items():
        need(build['version'] in cands[name], f'TypeId build contradicts the other evidence: {name}')
        typeid_excluded[name] = cands[name] - {build['version']}
        cands[name] = {build['version']}

    refused_map = propagate_requirements(cands, scores['requirements'], single_dir_crates, dir_label)

    rows = []
    ev_feats_all = scores.get('evidenced_features', {})
    for name in sorted(found):
        pos, crate, label, tested, fits, sources_disagree, imp, imp_fits, contradictions, pub = dir_meta[name]
        refused = refused_map[name]
        excluded = sorted(
            set(serde_excluded.get(crate, ())) | set(bin_excl.get(name, {}).keys()) | set(refused.keys())
            | typeid_excluded.get(name, set()),
            key=semver_key,
        )
        final = sorted(cands[name], key=semver_key)
        status = 'exact' if len(final) == 1 else 'range' if final else 'unknown'
        basis = []
        if fits:
            basis.append('replayed_location_fit')
        if imp_fits:
            basis.append('imported_location_fit')
        if pub['fits']:
            basis.append('published_location_fit')
        if label:
            basis.append('directory_label')
        if serde_excluded.get(crate):
            basis.append('refinement_exclusion')
        if bin_excl.get(name):
            basis.append('binary_code_or_data_witness')
        if refused:
            basis.append('dependency_requirement')
        build = builds.get(name)
        if build:
            basis.append('typeid_constant')

        fe = ev_feats_all.get(name, {'evidenced': [], 'witnesses': {}, 'declared_count': 0})
        withdrawn = WITHDRAWN_WITNESSES.get(name, {})
        need(set(withdrawn) <= set(fe['evidenced']), f'withdrawn witness is not in published.json: {name}')
        fe = {**fe, 'evidenced': [f for f in fe['evidenced'] if f not in withdrawn],
              'witnesses': {f: w for f, w in fe['witnesses'].items() if f not in withdrawn}}
        if build:
            need(set(fe['evidenced']) <= set(build['features']), f'TypeId build lacks an evidenced feature: {name}')
        range_info = None
        if status == 'range':
            need(name in RANGE_EXPLANATIONS, f'missing range explanation for {name}')
            rkind, rwhy = RANGE_EXPLANATIONS[name]
            range_info = {'classification': rkind, 'reason': rwhy}

        # Attach archive SHA-256 and VCS git SHA-1 for every surviving candidate version
        prov = {
            v: {
                'archive_sha256': pub['fitting_releases'][v]['sha256'],
                'vcs_sha1': pub['fitting_releases'][v]['vcs_sha1'],
            }
            for v in final
            if v in pub['fitting_releases']
        }

        rows.append({
            'directory': name,
            'crate': crate,
            'status': status,
            'versions': final,
            'version_provenance': prov,
            'evidence': {
                'positions': len(pos),
                'descriptors': examples[name]['count'],
                'positions_sha256': sha(json.dumps(pos).encode()),
                'example': examples[name]['example'],
                'binary_witness': bin_witnesses.get(name),
            },
            'replayed': {
                'tested': {v: tested[v] for v in sorted(tested, key=semver_key)},
                'fits': sorted(fits, key=semver_key),
                'sources_disagree': sources_disagree,
            },
            'imported': {
                'fits': sorted(imp_fits, key=semver_key),
                'status': imp['status'],
                'failing_sample': dict(sorted(imp['best_other'].items(), key=lambda kv: semver_key(kv[0]))),
                'contradicted_here': contradictions,
            },
            'published': {
                'index_sha256': pub['index_sha256'],
                'tested': pub['releases_tested'],
                'fits': pub['fits'],
            },
            'refused_by': {v: refused[v] for v in sorted(refused, key=semver_key)},
            'binary_excluded': dict(sorted(bin_excl.get(name, {}).items(), key=lambda kv: semver_key(kv[0]))),
            'label': label,
            'refinement_excluded': excluded,
            'basis': basis,
            'features': {
                'evidenced': fe['evidenced'],
                'witnesses': fe['witnesses'],
                'declared_count': fe['declared_count'],
                'withdrawn': withdrawn,
                'closure': 'typeid_proven' if build else 'unrecovered',
                'resolved': build['features'] if build else None,
            },
            'typeid_build': {k: build[k] for k in ('metadata', 'constants', 'example')} if build else None,
            'range_resolution': range_info,
            'strength': 'weak' if len(pos) < 4 else 'positions',
        })

    summary = {
        'exact': sum(r['status'] == 'exact' for r in rows),
        'range': sum(r['status'] == 'range' for r in rows),
        'range_proven_indistinguishable': sum(
            r['status'] == 'range' and r['range_resolution']['classification'] == 'proven_indistinguishable_on_linux_x86_64'
            for r in rows
        ),
        'range_open_code_diff': sum(
            r['status'] == 'range' and r['range_resolution']['classification'] == 'open_code_diff'
            for r in rows
        ),
        'unknown': sum(r['status'] == 'unknown' for r in rows),
        'with_evidenced_features': sum(bool(r['features']['evidenced']) for r in rows),
        'with_typeid_proven_build': sum(r['typeid_build'] is not None for r in rows),
        'total_published_releases_scored': scores['total_releases_scored'],
    }
    return {
        'task': 'RE-002',
        'issue': 11387,
        'schema_version': 2,
        'target_sha256': TARGET,
        'rule': 'a release fits when a token starts at every (file, line, column) of the directory\'s '
                'Location descriptors (RE-002-node115-data-objects/versions.py token_starts), counting a '
                'tab as one column or as four (published.py fits_line); scored exhaustively across all '
                'crates.io releases (7,269 total) and narrowed by offline-verified binary code/data '
                'witnesses and sparse-index dependency requirements',
        'private_forks_separation': {
            'hyper_public_vendor': {
                'directory': 'z_vendor/hyper',
                'version': '0.14.29',
                'location_positions': len(found['hyper']),
                'decode_fde_va': '0x2e2d6a0..0x2e2f89e',
                'decode_bytes': 8702,
                'discriminator_va': '0x2e2f00a',
            },
            'hyper_private_fork': {
                'directory': 'z_forks/hyper-fork',
                'upstream_base': '0.14.16',
                'decode_fde_vas': ['0x15c3480..0x15c5389', '0x16c83f0..0x16ca2f9', '0x2e2b790..0x2e2d699'],
                'decode_bytes': 7945,
                'note': 'Kept strictly separate from the 131 z_vendor public dependency rows; tracked under #11388',
            },
        },
        'inputs': {
            str((HERE / 'published.json').relative_to(ROOT)): sha((HERE / 'published.json').read_bytes()),
            IMPORTED[0]: sha(pinned(*IMPORTED)),
            SERDE[0]: sha(pinned(*SERDE)),
            **{str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in
               (TYPEID_PACKET / 'units.tsv', TYPEID_PACKET / 'types.json', HTTP_PACKET / 'units.tsv',
                HTTP_PACKET / 'types.json', TYPEID_PACKET / 'units-w2.tsv', TYPEID_PACKET / 'types-w2.json')},
        },
        'summary': summary,
        'directories': len(rows),
        'rows': rows,
    }


def typeid_builds(directories):
    """Directory -> crate build (version, features) fixed by TypeId constants of #115, recomputed here."""
    spec = importlib.util.spec_from_file_location('typeid_version_rows', TYPEID_PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.proven(directories)


def descriptor_examples(node):
    """Lowest descriptor VA per directory, re-read independently of versions.positions."""
    import partition
    part = partition.Partition(node, {'refs': [], 'tables': [], 'funcs': []})
    rel, out = node.relocations(), {}
    lo, hi = part.spans['.data.rel.ro']
    for slot in range(lo, hi - 23, 8):
        if slot in rel and part.location(slot, hi) == 24:
            path_va = rel[slot][2]
            path = node.read(path_va, struct.unpack('<Q', node.read(slot + 8, 8))[0]).decode()
            m = re.search(r'z_vendor/([^/]+)/(.*)', path)
            if m:
                line, col = struct.unpack('<II', node.read(slot + 16, 8))
                e = out.setdefault(m[1], {'count': 0, 'example': None})
                e['count'] += 1
                if e['example'] is None:
                    e['example'] = {'descriptor_va': hex(slot), 'path_va': hex(path_va),
                                    'file': m[2], 'line': line, 'column': col}
    return out


def serde_exclusions(records):
    """Releases the serde bound packet excludes; serde, serde_core and serde_derive are lockstep."""
    data = json.loads(records)
    need(data['target_sha256'] == TARGET, 'serde packet target')
    out = [v for v, f in data['fits']['serde_core'].items() if not f['fits_all']]
    for v in out:
        need(data['lockstep_pins'][f'serde_core {v}']['serde_derive'] == '=' + v, 'lockstep pin')
    need(out == ['1.0.230'], 'serde packet exclusions changed')
    return [{'crate': c, 'excluded': out} for c in ('serde', 'serde_core', 'serde_derive')]


def validate(t):
    need(t['target_sha256'] == TARGET, 'table target')
    rows = t['rows']
    need(len(rows) == 131 and len({r['directory'] for r in rows}) == 131, '131-directory universe')
    need('hyper_public_vendor' in t.get('private_forks_separation', {})
         and 'hyper_private_fork' in t.get('private_forks_separation', {}),
         'hyper fork separation missing')
    for r in rows:
        need(r['status'] == {0: 'unknown', 1: 'exact'}.get(len(r['versions']), 'range'), 'status/version count')
        need(r['label'] is None or r['versions'] in ([], [r['label']]), 'label violated: ' + r['directory'])
        need(not set(r['versions']) & set(r['refinement_excluded']), 'excluded release kept: ' + r['directory'])
        need(not set(r['versions']) & set(r['imported']['contradicted_here']), 'contradicted release kept')
        need(r['published']['tested'] > 0, 'untested crate in exhaustive published set: ' + r['directory'])
        rescored = set(r['replayed']['fits']) | set(r['published']['fits'])
        need(set(r['versions']) <= rescored, 'release without published location fit: ' + r['directory'])
        failed = {v for v, x in r['replayed']['tested'].items() if x['agreeing'] != r['evidence']['positions']}
        need(not set(r['versions']) & (failed | set(r['imported']['failing_sample']) - rescored),
             'failing release kept: ' + r['directory'])
        for v in r['replayed']['fits']:
            need(r['replayed']['tested'][v]['agreeing'] == r['evidence']['positions'], 'partial fit promoted')
        need(not set(WITHDRAWN_WITNESSES.get(r['directory'], {})) & set(r['features']['evidenced']),
             'withdrawn feature witness: ' + r['directory'])
        proven = r.get('typeid_build') is not None
        need(proven == ('typeid_constant' in r['basis']) and (not proven or r['status'] == 'exact'), 'TypeId build row')
        need(isinstance(r['features'], dict)
             and r['features'].get('closure') == ('typeid_proven' if proven else 'unrecovered')
             and isinstance(r['features'].get('resolved'), list) == proven,
             'feature closure overclaim: ' + r['directory'])
        if r['status'] == 'range':
            need(isinstance(r.get('range_resolution'), dict)
                 and r['range_resolution'].get('classification') in (
                     'proven_indistinguishable_on_linux_x86_64', 'open_code_diff')
                 and bool(r['range_resolution'].get('reason')),
                 'missing range resolution reason: ' + r['directory'])
        else:
            need(r.get('range_resolution') is None, 'unexpected range_resolution on non-range row')


def controls(t):
    def row(d, name):
        return next(r for r in d['rows'] if r['directory'] == name)

    mutations = [
        ('drop directory', lambda d: d['rows'].pop()),
        ('wrong target', lambda d: d.update(target_sha256='0' * 64)),
        ('serde 1.0.230 kept', lambda d: row(d, 'serde_core').update(versions=['1.0.227', '1.0.228', '1.0.229', '1.0.230'], status='range')),
        ('label override', lambda d: row(d, 'hashbrown-0.15.2').update(versions=['0.15.3'])),
        ('unfit release promoted', lambda d: row(d, 'alloy-consensus').update(versions=['1.7.3'], status='exact')),
        ('release refused by a parent kept', lambda d: row(d, 'alloy-eips').update(versions=['2.1.1'], status='exact')),
        ('feature closure overclaim', lambda d: d['rows'][0]['features'].update(closure='complete')),
        ('replay-failing release kept', lambda d: row(d, 'memchr').update(versions=['2.8.2', '2.8.3'], status='range')),
        ('import-failing release kept', lambda d: row(d, 'keccak-asm').update(versions=['0.1.6', '0.1.9'], status='range')),
        ('hyper 0.14.30 kept despite binary witness', lambda d: row(d, 'hyper').update(versions=['0.14.29', '0.14.30'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('ark-bn254 0.5.0-alpha.0 kept despite binary witness', lambda d: row(d, 'ark-bn254').update(versions=['0.5.0-alpha.0', '0.5.0'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('itoa 1.0.17 kept despite binary witness', lambda d: row(d, 'itoa').update(versions=['1.0.11', '1.0.17'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('range row missing resolution reason', lambda d: row(d, 'lru').update(range_resolution=None)),
        ('tokio 1.53.0 kept despite its TypeId build', lambda d: row(d, 'tokio').update(versions=['1.53.0', '1.53.1'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('memchr 2.8.2 instead of the TypeId build', lambda d: row(d, 'memchr').update(versions=['2.8.2'])),
        ('serde_json 1.0.152 kept despite its TypeId build', lambda d: row(d, 'serde_json').update(versions=['1.0.151', '1.0.152'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('openssl 0.10.73 instead of the TypeId build', lambda d: row(d, 'openssl').update(versions=['0.10.73'])),
        ('h2 unstable from a module declared with and without it', lambda d: row(d, 'h2')['features'].update(evidenced=['unstable'])),
        ('feature closure without a TypeId build', lambda d: row(d, 'lru')['features'].update(closure='typeid_proven', resolved=['std'])),
        ('want 0.3.0 kept despite binary witness', lambda d: row(d, 'want').update(versions=['0.3.0', '0.3.1', '0.3.2'], status='range')),
        ('sec1 0.3.0 kept despite k256/elliptic-curve requirement', lambda d: row(d, 'sec1').update(versions=['0.3.0', '0.7.3'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('icu_normalizer 1.4.3 kept despite 1.5.0 uts46d_v1 table witness', lambda d: row(d, 'icu_normalizer').update(versions=['1.4.3', '1.5.0'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('icu_collections 1.4.0 kept despite icu_normalizer 1.5.0 coupling', lambda d: row(d, 'icu_collections').update(versions=['1.4.0', '1.5.0'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('alloy-consensus 2.2.0 kept despite 2.3.0 fallback_decode witness', lambda d: row(d, 'alloy-consensus').update(versions=['2.2.0', '2.3.0'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('alloy-sol-types 1.6.0 kept despite 1.6.1 topic/error witness', lambda d: row(d, 'alloy-sol-types').update(versions=['1.6.0', '1.6.1'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('futures-core 0.3.32 kept despite 0.3.31 AtomicWaker fetch_and witness', lambda d: row(d, 'futures-core').update(versions=['0.3.31', '0.3.32'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('serde_path_to_error 0.1.15 kept despite 0.1.16+ Segment::fmt witness', lambda d: row(d, 'serde_path_to_error').update(versions=['0.1.15', '0.1.16', '0.1.17', '0.1.18', '0.1.19'], status='range')),
        ('httparse 1.9.5 kept despite 1.9.4 avx2->sse42 witness', lambda d: row(d, 'httparse').update(versions=['1.9.4', '1.9.5'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('mio 1.2.0 kept despite 1.2.1+ epoll_wait clamp witness', lambda d: row(d, 'mio').update(versions=['1.2.0', '1.2.1', '1.2.2', '1.2.3', '1.2.4', '1.2.5', '1.2.6'], status='range')),
        ('alloy-trie 0.9.4 kept despite 0.9.5+ RlpNode 34B align-1 witness', lambda d: row(d, 'alloy-trie').update(versions=['0.9.4', '0.9.5', '0.9.6', '0.9.7', '0.9.8'], status='range')),
        ('lru 0.16.1 kept despite hashbrown-0.16.1 call-graph witness', lambda d: row(d, 'lru').update(versions=['0.16.1', '0.16.2', '0.16.3', '0.16.4'], status='range')),
        ('jsonrpsee-core 0.26.2 kept despite direct InvalidRequest prepare_error witness', lambda d: row(d, 'jsonrpsee-core').update(versions=['0.25.0', '0.25.1', '0.26.0', '0.26.1', '0.26.2'], status='range')),
        ('ethers-core 2.0.10 kept despite 2.0.14 line 406 assert_eq!(64) witness', lambda d: row(d, 'ethers-core').update(versions=['2.0.10', '2.0.14'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('anyhow 1.0.101 kept despite +0x28 ErrorVTable object_backtrace witness', lambda d: row(d, 'anyhow').update(versions=['1.0.80', '1.0.86', '1.0.101'], status='range')),
        ('alloy-primitives 1.8.0 kept despite unbounded BytesVisitor::visit_seq alloc witness', lambda d: row(d, 'alloy-primitives').update(versions=['1.6.1', '1.8.0'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
        ('alloy-primitives 1.7.0 kept despite alloy-trie B256 memcmp(32) witness', lambda d: row(d, 'alloy-primitives').update(versions=['1.6.1', '1.7.0'], status='range', range_resolution={'classification': 'open_code_diff', 'reason': 'x'})),
    ]
    for label, mutate in mutations:
        d = copy.deepcopy(t)
        mutate(d)
        try:
            validate(d)
        except ValueError:
            print('REJECTED', label)
        else:
            raise ValueError('control accepted: ' + label)

    # Shifted-column controls
    node = scan.Node()
    pos = sorted(versions.positions(node)['memchr'])
    src = next(d for d in source_roots()['memchr']['2.8.2'])
    need(versions.score(src, pos, {}) == len(pos), 'memchr 2.8.2 control fit')
    shifted = [(f, line, col + 1) for f, line, col in pos]
    need(versions.score(src, shifted, {}) < len(pos), 'shifted positions still fit')
    print('REJECTED memchr 2.8.2 with every column shifted by one')

    pos = sorted(versions.positions(node)['impl-serde'])
    lines = published.directory_lines(source_roots()['impl-serde']['0.4.0'][0])
    need(published.agreeing(lines, pos, published.fits_line) == len(pos), 'impl-serde 0.4.0 control fit')
    need(published.agreeing(lines, pos, versions.token_starts) < len(pos), 'impl-serde 0.4.0 fits without tabs')
    shifted = [(f, line, col + 1) for f, line, col in pos]
    need(published.agreeing(lines, shifted, published.fits_line) < len(pos), 'shifted tabbed positions still fit')
    print('REJECTED impl-serde 0.4.0 with every column shifted by one')

    # Binary witness corruption control: flip byte at 0x2e2f00c (ChunkedState::Size 1 -> Start 0) in memory
    class FakeNode:
        def __init__(self, real, flip_va, new_byte):
            self._real = real
            self._flip_va = flip_va
            self._new_byte = new_byte
            self.data = real.data
        def raw(self, name):
            return self._real.raw(name)
        def read(self, va, n):
            b = bytearray(self._real.read(va, n))
            if va <= self._flip_va < va + n:
                b[self._flip_va - va] = self._new_byte
            return bytes(b)
        def relocations(self):
            return self._real.relocations()

    for desc, flip_va, new_byte in (
        ('hyper 0x2e2f00c flipped from ChunkedState::Size(1) to Start(0)', 0x2E2F00C, 0x00),
        ('want 0x5d0df80 flipped byte in Giver::poll_want', 0x5D0DF80, node.read(0x5D0DF80, 1)[0] ^ 0xFF),
        ('k256 0x64f3cd8 flipped byte in GEN_LOOKUP_TABLE', 0x64F3CD8, node.read(0x64F3CD8, 1)[0] ^ 0xFF),
        ('icu_normalizer_data 0x62b2ac flipped byte in uts46d_v1[0]', 0x62B2AC, node.read(0x62B2AC, 1)[0] ^ 0xFF),
        ('alloy-consensus 0x22df45e flipped byte in fallback UnexpectedType(0)', 0x22DF45E, node.read(0x22DF45E, 1)[0] ^ 0xFF),
        ('alloy-sol-types 0x3897358 flipped byte in 3-topic jne check', 0x3897358, node.read(0x3897358, 1)[0] ^ 0xFF),
        ('futures-core 0x14fbd14 flipped byte in AtomicWaker::wake lock andq $-3', 0x14FBD14, node.read(0x14FBD14, 1)[0] ^ 0xFF),
        ('serde_path_to_error 0x5c5f130 flipped byte in Segment::fmt', 0x5C5F130, node.read(0x5C5F130, 1)[0] ^ 0xFF),
        ('httparse 0x2e5725e flipped byte in avx2->sse42 tail-call', 0x2E5725E, node.read(0x2E5725E, 1)[0] ^ 0xFF),
        ('mio 0x5ceedd0 flipped byte in epoll_wait i32::MAX clamp', 0x5CEEDD0, node.read(0x5CEEDD0, 1)[0] ^ 0xFF),
        ('alloy-trie 0x14248a1 flipped RlpNode size 0x22 -> 0x24', 0x14248A1, 0x24),
        ('lru 0x24a614e flipped call to hashbrown-0.16.1', 0x24A614E, node.read(0x24A614E, 1)[0] ^ 0xFF),
        ('jsonrpsee-core 0x2e38876 flipped prepare_error call to InvalidRequest', 0x2E38876, node.read(0x2E38876, 1)[0] ^ 0xFF),
        ('ethers-core 0x16a2462 flipped assert_eq!(pubkey.len(), 64) lea', 0x16A2462, node.read(0x16A2462, 1)[0] ^ 0xFF),
        ('anyhow 0x1456899 flipped ErrorVTable object_backtrace offset 0x28 -> 0x30', 0x1456899, 0x30),
        ('serde_json 0x158f635 flipped quote check in next_key_seed', 0x158F635, node.read(0x158F635, 1)[0] ^ 0xFF),
        ('alloy-primitives 0x3efa2fe flipped unbounded alloc mov %r15,%rdi', 0x3EFA2FE, node.read(0x3EFA2FE, 1)[0] ^ 0xFF),
        ('alloy-primitives 0x144c50a flipped B256 quicksort mov $0x20,%edx', 0x144C50A, node.read(0x144C50A, 1)[0] ^ 0xFF),
    ):
        try:
            verify_binary_refinements(FakeNode(node, flip_va, new_byte), versions.positions(node))
        except ValueError:
            print('REJECTED ' + desc)
        else:
            raise ValueError('control accepted: ' + desc)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    imported = json.loads(pinned(*IMPORTED))
    need(imported['target_sha256'] == TARGET, 'imported target')
    t = derive(imported, pinned(*SERDE))
    validate(t)
    controls(t)
    data = (json.dumps(t, indent=1, sort_keys=True) + '\n').encode()
    out = HERE / 'table.json'
    if args.write:
        out.write_bytes(data)
    need(out.read_bytes() == data, 'table drift')
    print('PASS', TARGET, t['summary'], f"{t['directories']}/131 directories", 'TABLE', sha(data))


if __name__ == '__main__':
    main()
