#!/usr/bin/env python3
"""RE-002 (#3929): Wave-3 h2/hyper/hyper-tls/native-tls/futures-util pure-vendor FDE census on Node #115.

Matches complete `.eh_frame` `.text` FDEs compiled offline from unmodified
permissively licensed crates.io sources (`h2 0.3.26` / `0.3.27`, `hyper 0.14.16` /
`0.14.29` / `0.14.32`, `hyper-tls 0.5.0`, `native-tls 0.2.18`, `tokio-native-tls 0.3.1`,
`axum 0.6.20`, `http 0.2.12`, `http-body 0.4.6`, `futures-util`, `openssl 0.10.82`,
`tokio 1.53.1` [default-features=false], `hashbrown`, `memchr`, `tracing 0.1.41[log]`,
`log 0.4.35[max_level_off]`) under `rustc +1.95.0` ThinLTO (`opt-level=3`,
`overflow-checks=true`, `tikv-jemallocator=0.6.0`, `RUSTFLAGS="-C save-temps"`) across
four deterministic lanes:
  - `lane_ps`: `harness/w_h1416` (`hyper 0.14.16` + `h2 0.3.26`, default CGUs)
  - `lane_h1416_cgu1`: `harness/w_h1416` (`hyper 0.14.16` + `h2 0.3.26`, `-C codegen-units=1`)
  - `lane_h1429_ext`: `harness/w_h1429` (`hyper 0.14.29` + `h2 0.3.26` + `axum 0.6.20`, default CGUs)
  - `lane_h1432_h227`: `harness/w_h1432` (`hyper 0.14.32` + `h2 0.3.27`, default CGUs)

Strictly dependency-tagged ONLY (`dependency: "vendored-crates"`,
`component: "foundation"`, zero first-party credit, zero `drop_in_place`,
zero `core`/`alloc`/`std` sysroot credit).
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / "artifacts/node/115/hl-node").is_file() and (p / "tools/byte_progress.py").is_file():
            return p
    raise SystemExit("Could not locate repository root")


ROOT = find_repo_root(HERE)
TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-002-i3929-revm-serde-h2-vendor-wave4"
WINDOW_PREFIX = "node115-i3929-rshw4-"
MIN_BYTES = 48
MIN_UNMASKED_BYTES = 36

CRATE_META = {
    'ahash': ('vendored-crates:ahash', 'ahash', '0.8.15', 'MIT OR Apache-2.0'),
    'allocator_api2': ('vendored-crates:allocator-api2', 'allocator-api2', '0.2.22', 'MIT OR Apache-2.0'),
    'alloy_eip2124': ('vendored-crates:alloy-eip2124', 'alloy-eip2124', '0.2.0', 'MIT OR Apache-2.0'),
    'alloy_eip2930': ('vendored-crates:alloy-eip2930', 'alloy-eip2930', '0.2.4', 'MIT OR Apache-2.0'),
    'alloy_eip7702': ('vendored-crates:alloy-eip7702', 'alloy-eip7702', '0.6.4', 'MIT OR Apache-2.0'),
    'alloy_eip7928': ('vendored-crates:alloy-eip7928', 'alloy-eip7928', '0.4.5', 'MIT OR Apache-2.0'),
    'alloy_eip8141': ('vendored-crates:alloy-eip8141', 'alloy-eip8141', '0.2.0', 'MIT OR Apache-2.0'),
    'alloy_eips': ('vendored-crates:alloy-eips', 'alloy-eips', '2.6.1', 'MIT OR Apache-2.0'),
    'alloy_json_abi': ('vendored-crates:alloy-json-abi', 'alloy-json-abi', '1.7.3', 'MIT OR Apache-2.0'),
    'alloy_primitives': ('vendored-crates:alloy-primitives', 'alloy-primitives', '1.7.3', 'MIT OR Apache-2.0'),
    'alloy_rlp': ('vendored-crates:alloy-rlp', 'alloy-rlp', '0.3.17', 'MIT OR Apache-2.0'),
    'alloy_rlp_derive': ('vendored-crates:alloy-rlp-derive', 'alloy-rlp-derive', '0.3.17', 'MIT OR Apache-2.0'),
    'alloy_serde': ('vendored-crates:alloy-serde', 'alloy-serde', '2.6.1', 'MIT OR Apache-2.0'),
    'alloy_sol_macro': ('vendored-crates:alloy-sol-macro', 'alloy-sol-macro', '1.7.3', 'MIT OR Apache-2.0'),
    'alloy_sol_macro_expander': ('vendored-crates:alloy-sol-macro-expander', 'alloy-sol-macro-expander', '1.7.3', 'MIT OR Apache-2.0'),
    'alloy_sol_macro_input': ('vendored-crates:alloy-sol-macro-input', 'alloy-sol-macro-input', '1.7.3', 'MIT OR Apache-2.0'),
    'alloy_sol_type_parser': ('vendored-crates:alloy-sol-type-parser', 'alloy-sol-type-parser', '1.7.3', 'MIT OR Apache-2.0'),
    'alloy_sol_types': ('vendored-crates:alloy-sol-types', 'alloy-sol-types', '1.7.3', 'MIT OR Apache-2.0'),
    'ar_archive_writer': ('vendored-crates:ar_archive_writer', 'ar_archive_writer', '0.5.5', 'Apache-2.0 WITH LLVM-exception'),
    'ark_bls12_381': ('vendored-crates:ark-bls12-381', 'ark-bls12-381', '0.5.0', 'MIT OR Apache-2.0'),
    'ark_bn254': ('vendored-crates:ark-bn254', 'ark-bn254', '0.5.0', 'MIT OR Apache-2.0'),
    'ark_ec': ('vendored-crates:ark-ec', 'ark-ec', '0.5.0', 'MIT OR Apache-2.0'),
    'ark_ff': ('vendored-crates:ark-ff', 'ark-ff', '0.6.0', 'MIT OR Apache-2.0'),
    'ark_ff_asm': ('vendored-crates:ark-ff-asm', 'ark-ff-asm', '0.6.0', 'MIT OR Apache-2.0'),
    'ark_ff_macros': ('vendored-crates:ark-ff-macros', 'ark-ff-macros', '0.6.0', 'MIT OR Apache-2.0'),
    'ark_poly': ('vendored-crates:ark-poly', 'ark-poly', '0.5.0', 'MIT OR Apache-2.0'),
    'ark_r1cs_std': ('vendored-crates:ark-r1cs-std', 'ark-r1cs-std', '0.5.0', 'MIT/Apache-2.0'),
    'ark_relations': ('vendored-crates:ark-relations', 'ark-relations', '0.5.1', 'MIT/Apache-2.0'),
    'ark_serialize': ('vendored-crates:ark-serialize', 'ark-serialize', '0.6.0', 'MIT OR Apache-2.0'),
    'ark_serialize_derive': ('vendored-crates:ark-serialize-derive', 'ark-serialize-derive', '0.6.0', 'MIT OR Apache-2.0'),
    'ark_std': ('vendored-crates:ark-std', 'ark-std', '0.6.0', 'MIT/Apache-2.0'),
    'arrayref': ('vendored-crates:arrayref', 'arrayref', '0.3.9', 'BSD-2-Clause'),
    'arrayvec': ('vendored-crates:arrayvec', 'arrayvec', '0.7.9', 'MIT OR Apache-2.0'),
    'aurora_engine_modexp': ('vendored-crates:aurora-engine-modexp', 'aurora-engine-modexp', '1.3.0', 'CC0-1.0'),
    'auto_impl': ('vendored-crates:auto_impl', 'auto_impl', '1.4.0', 'MIT OR Apache-2.0'),
    'autocfg': ('vendored-crates:autocfg', 'autocfg', '1.5.1', 'Apache-2.0 OR MIT'),
    'base16ct': ('vendored-crates:base16ct', 'base16ct', '0.2.0', 'Apache-2.0 OR MIT'),
    'base64': ('vendored-crates:base64', 'base64', '0.23.1', 'MIT OR Apache-2.0'),
    'base64ct': ('vendored-crates:base64ct', 'base64ct', '1.8.3', 'Apache-2.0 OR MIT'),
    'bitcoin_consensus_encoding': ('vendored-crates:bitcoin-consensus-encoding', 'bitcoin-consensus-encoding', '1.3.0', 'CC0-1.0'),
    'bitcoin_hashes': ('vendored-crates:bitcoin_hashes', 'bitcoin_hashes', '0.14.101', 'CC0-1.0'),
    'bitcoin_internals': ('vendored-crates:bitcoin-internals', 'bitcoin-internals', '0.7.0', 'CC0-1.0'),
    'bitcoin_io': ('vendored-crates:bitcoin-io', 'bitcoin-io', '0.1.101', 'CC0-1.0'),
    'bitflags': ('vendored-crates:bitflags', 'bitflags', '2.13.2', 'MIT OR Apache-2.0'),
    'bitvec': ('vendored-crates:bitvec', 'bitvec', '1.1.1', 'MIT'),
    'block_buffer': ('vendored-crates:block-buffer', 'block-buffer', '0.12.2', 'MIT OR Apache-2.0'),
    'blst': ('vendored-crates:blst', 'blst', '0.3.17', 'Apache-2.0'),
    'borsh': ('vendored-crates:borsh', 'borsh', '1.9.0', 'MIT OR Apache-2.0'),
    'borsh_derive': ('vendored-crates:borsh-derive', 'borsh-derive', '1.9.0', 'Apache-2.0'),
    'bs58': ('vendored-crates:bs58', 'bs58', '0.5.1', 'MIT/Apache-2.0'),
    'byte_slice_cast': ('vendored-crates:byte-slice-cast', 'byte-slice-cast', '1.2.3', 'MIT'),
    'byteorder': ('vendored-crates:byteorder', 'byteorder', '1.5.0', 'Unlicense OR MIT'),
    'bytes': ('vendored-crates:bytes', 'bytes', '1.11.1', 'MIT'),
    'c_kzg': ('vendored-crates:c-kzg', 'c-kzg', '2.1.8', 'Apache-2.0'),
    'cc': ('vendored-crates:cc', 'cc', '1.12.0', 'MIT OR Apache-2.0'),
    'cfg_aliases': ('vendored-crates:cfg_aliases', 'cfg_aliases', '0.2.2', 'MIT'),
    'cfg_if': ('vendored-crates:cfg-if', 'cfg-if', '1.0.5', 'MIT OR Apache-2.0'),
    'chacha20': ('vendored-crates:chacha20', 'chacha20', '0.10.2', 'MIT OR Apache-2.0'),
    'chrono': ('vendored-crates:chrono', 'chrono', '0.4.45', 'MIT OR Apache-2.0'),
    'const_format': ('vendored-crates:const_format', 'const_format', '0.2.37', 'Zlib'),
    'const_format_proc_macros': ('vendored-crates:const_format_proc_macros', 'const_format_proc_macros', '0.2.37', 'Zlib'),
    'const_hex': ('vendored-crates:const-hex', 'const-hex', '1.20.0', 'MIT OR Apache-2.0'),
    'const_oid': ('vendored-crates:const-oid', 'const-oid', '0.9.6', 'Apache-2.0 OR MIT'),
    'convert_case': ('vendored-crates:convert_case', 'convert_case', '0.10.0', 'MIT'),
    'core_detect': ('vendored-crates:core_detect', 'core_detect', '1.0.0', 'MIT/Apache-2.0'),
    'cpufeatures': ('vendored-crates:cpufeatures', 'cpufeatures', '0.3.2', 'MIT OR Apache-2.0'),
    'crc': ('vendored-crates:crc', 'crc', '3.4.0', 'MIT OR Apache-2.0'),
    'crc_catalog': ('vendored-crates:crc-catalog', 'crc-catalog', '2.5.0', 'MIT OR Apache-2.0'),
    'crunchy': ('vendored-crates:crunchy', 'crunchy', '0.2.4', 'MIT'),
    'crypto_bigint': ('vendored-crates:crypto-bigint', 'crypto-bigint', '0.5.5', 'Apache-2.0 OR MIT'),
    'crypto_common': ('vendored-crates:crypto-common', 'crypto-common', '0.2.2', 'MIT OR Apache-2.0'),
    'darling': ('vendored-crates:darling', 'darling', '0.24.1', 'MIT'),
    'darling_core': ('vendored-crates:darling_core', 'darling_core', '0.24.1', 'MIT'),
    'darling_macro': ('vendored-crates:darling_macro', 'darling_macro', '0.24.1', 'MIT'),
    'der': ('vendored-crates:der', 'der', '0.7.10', 'Apache-2.0 OR MIT'),
    'deranged': ('vendored-crates:deranged', 'deranged', '0.5.9', 'MIT OR Apache-2.0'),
    'derivative': ('vendored-crates:derivative', 'derivative', '2.2.0', 'MIT/Apache-2.0'),
    'derive_more': ('vendored-crates:derive_more', 'derive_more', '2.1.1', 'MIT'),
    'derive_more_impl': ('vendored-crates:derive_more-impl', 'derive_more-impl', '2.1.1', 'MIT'),
    'derive_where': ('vendored-crates:derive-where', 'derive-where', '1.7.0', 'MIT OR Apache-2.0'),
    'digest': ('vendored-crates:digest', 'digest', '0.11.3', 'MIT OR Apache-2.0'),
    'dunce': ('vendored-crates:dunce', 'dunce', '1.0.5', 'CC0-1.0 OR MIT-0 OR Apache-2.0'),
    'dyn_clone': ('vendored-crates:dyn-clone', 'dyn-clone', '1.0.20', 'MIT OR Apache-2.0'),
    'ecdsa': ('vendored-crates:ecdsa', 'ecdsa', '0.16.9', 'Apache-2.0 OR MIT'),
    'educe': ('vendored-crates:educe', 'educe', '0.6.0', 'MIT'),
    'either': ('vendored-crates:either', 'either', '1.19.0', 'MIT OR Apache-2.0'),
    'elliptic_curve': ('vendored-crates:elliptic-curve', 'elliptic-curve', '0.13.8', 'Apache-2.0 OR MIT'),
    'enum_ordinalize': ('vendored-crates:enum-ordinalize', 'enum-ordinalize', '4.4.2', 'MIT'),
    'enum_ordinalize_derive': ('vendored-crates:enum-ordinalize-derive', 'enum-ordinalize-derive', '4.4.2', 'MIT'),
    'equivalent': ('vendored-crates:equivalent', 'equivalent', '1.0.3', 'Apache-2.0 OR MIT'),
    'fastrand': ('vendored-crates:fastrand', 'fastrand', '2.5.0', 'Apache-2.0 OR MIT'),
    'fastrlp': ('vendored-crates:fastrlp', 'fastrlp', '0.4.0', 'MPL-2.0'),
    'ff': ('vendored-crates:ff', 'ff', '0.13.1', 'MIT/Apache-2.0'),
    'find_msvc_tools': ('vendored-crates:find-msvc-tools', 'find-msvc-tools', '0.1.16', 'MIT OR Apache-2.0'),
    'fixed_cache': ('vendored-crates:fixed-cache', 'fixed-cache', '0.1.11', 'MIT OR Apache-2.0'),
    'fixed_hash': ('vendored-crates:fixed-hash', 'fixed-hash', '0.8.0', 'MIT OR Apache-2.0'),
    'fnv': ('vendored-crates:fnv', 'fnv', '1.0.7', 'Apache-2.0 / MIT'),
    'foldhash': ('vendored-crates:foldhash', 'foldhash', '0.2.0', 'Zlib'),
    'foreign_types': ('vendored-crates:foreign-types', 'foreign-types', '0.3.2', 'MIT/Apache-2.0'),
    'foreign_types_shared': ('vendored-crates:foreign-types-shared', 'foreign-types-shared', '0.1.1', 'MIT/Apache-2.0'),
    'funty': ('vendored-crates:funty', 'funty', '2.0.0', 'MIT'),
    'futures_channel': ('vendored-crates:futures-channel', 'futures-channel', '0.3.34', 'MIT OR Apache-2.0'),
    'futures_core': ('vendored-crates:futures-core', 'futures-core', '0.3.34', 'MIT OR Apache-2.0'),
    'futures_sink': ('vendored-crates:futures-sink', 'futures-sink', '0.3.34', 'MIT OR Apache-2.0'),
    'futures_task': ('vendored-crates:futures-task', 'futures-task', '0.3.34', 'MIT OR Apache-2.0'),
    'futures_util': ('vendored-crates:futures-util', 'futures-util', '0.3.34', 'MIT OR Apache-2.0'),
    'generic_array': ('vendored-crates:generic-array', 'generic-array', '0.14.7', 'MIT'),
    'getrandom': ('vendored-crates:getrandom', 'getrandom', '0.2.17', 'MIT OR Apache-2.0'),
    'group': ('vendored-crates:group', 'group', '0.13.0', 'MIT/Apache-2.0'),
    'h2': ('vendored-crates:h2', 'h2', '0.3.26', 'MIT'),
    'hashbrown': ('vendored-crates:hashbrown', 'hashbrown', '0.17.2', 'MIT OR Apache-2.0'),
    'heck': ('vendored-crates:heck', 'heck', '0.5.0', 'MIT OR Apache-2.0'),
    'hex': ('vendored-crates:hex', 'hex', '0.4.3', 'MIT OR Apache-2.0'),
    'hex_conservative': ('vendored-crates:hex-conservative', 'hex-conservative', '1.3.0', 'CC0-1.0'),
    'hmac': ('vendored-crates:hmac', 'hmac', '0.12.1', 'MIT OR Apache-2.0'),
    'http': ('vendored-crates:http', 'http', '0.2.12', 'MIT OR Apache-2.0'),
    'http_body': ('vendored-crates:http-body', 'http-body', '0.4.6', 'MIT'),
    'httparse': ('vendored-crates:httparse', 'httparse', '1.10.1', 'MIT OR Apache-2.0'),
    'httpdate': ('vendored-crates:httpdate', 'httpdate', '1.0.4', 'MIT OR Apache-2.0'),
    'hybrid_array': ('vendored-crates:hybrid-array', 'hybrid-array', '0.4.16', 'MIT OR Apache-2.0'),
    'hyper': ('vendored-crates:hyper', 'hyper', '0.14.16', 'MIT'),
    'hyper_tls': ('vendored-crates:hyper-tls', 'hyper-tls', '0.5.0', 'MIT/Apache-2.0'),
    'iana_time_zone': ('vendored-crates:iana-time-zone', 'iana-time-zone', '0.1.65', 'MIT OR Apache-2.0'),
    'ident_case': ('vendored-crates:ident_case', 'ident_case', '1.0.1', 'MIT/Apache-2.0'),
    'impl_codec': ('vendored-crates:impl-codec', 'impl-codec', '0.6.0', 'MIT OR Apache-2.0'),
    'impl_serde': ('vendored-crates:impl-serde', 'impl-serde', '0.4.0', 'MIT OR Apache-2.0'),
    'impl_trait_for_tuples': ('vendored-crates:impl-trait-for-tuples', 'impl-trait-for-tuples', '0.2.3', 'Apache-2.0/MIT'),
    'indexmap': ('vendored-crates:indexmap', 'indexmap', '2.15.0', 'Apache-2.0 OR MIT'),
    'itertools': ('vendored-crates:itertools', 'itertools', '0.13.0', 'MIT OR Apache-2.0'),
    'itoa': ('vendored-crates:itoa', 'itoa', '1.0.19', 'MIT OR Apache-2.0'),
    'jiff': ('vendored-crates:jiff', 'jiff', '1.1.1', 'Unlicense OR MIT'),
    'jiff_core': ('vendored-crates:jiff-core', 'jiff-core', '1.1.1', 'Unlicense OR MIT'),
    'k256': ('vendored-crates:k256', 'k256', '0.13.4', 'Apache-2.0 OR MIT'),
    'keccak': ('vendored-crates:keccak', 'keccak', '0.2.2', 'Apache-2.0 OR MIT'),
    'keccak_asm': ('vendored-crates:keccak-asm', 'keccak-asm', '0.1.9', 'BSD-3-Clause'),
    'konst': ('vendored-crates:konst', 'konst', '0.2.20', 'Zlib'),
    'konst_macro_rules': ('vendored-crates:konst_macro_rules', 'konst_macro_rules', '0.2.19', 'Zlib'),
    'libm': ('vendored-crates:libm', 'libm', '0.2.16', 'MIT'),
    'log': ('vendored-crates:log', 'log', '0.4.35', 'MIT OR Apache-2.0'),
    'macro_string': ('vendored-crates:macro-string', 'macro-string', '0.2.0', 'MIT OR Apache-2.0'),
    'memchr': ('vendored-crates:memchr', 'memchr', '2.8.4', 'Unlicense OR MIT'),
    'mio': ('vendored-crates:mio', 'mio', '1.2.6', 'MIT'),
    'native_tls': ('vendored-crates:native-tls', 'native-tls', '0.2.18', 'MIT OR Apache-2.0'),
    'nonmax': ('vendored-crates:nonmax', 'nonmax', '0.5.5', 'MIT OR Apache-2.0'),
    'num': ('vendored-crates:num', 'num', '0.4.3', 'MIT OR Apache-2.0'),
    'num_bigint': ('vendored-crates:num-bigint', 'num-bigint', '0.4.8', 'MIT OR Apache-2.0'),
    'num_complex': ('vendored-crates:num-complex', 'num-complex', '0.4.6', 'MIT OR Apache-2.0'),
    'num_conv': ('vendored-crates:num-conv', 'num-conv', '0.2.2', 'MIT OR Apache-2.0'),
    'num_cpus': ('vendored-crates:num_cpus', 'num_cpus', '1.17.0', 'MIT OR Apache-2.0'),
    'num_integer': ('vendored-crates:num-integer', 'num-integer', '0.1.47', 'MIT OR Apache-2.0'),
    'num_iter': ('vendored-crates:num-iter', 'num-iter', '0.1.46', 'MIT OR Apache-2.0'),
    'num_rational': ('vendored-crates:num-rational', 'num-rational', '0.4.2', 'MIT OR Apache-2.0'),
    'num_traits': ('vendored-crates:num-traits', 'num-traits', '0.2.19', 'MIT OR Apache-2.0'),
    'object': ('vendored-crates:object', 'object', '0.39.1', 'Apache-2.0 OR MIT'),
    'once_cell': ('vendored-crates:once_cell', 'once_cell', '1.21.4', 'MIT OR Apache-2.0'),
    'openssl': ('vendored-crates:openssl', 'openssl', '0.10.82', 'Apache-2.0'),
    'openssl_macros': ('vendored-crates:openssl-macros', 'openssl-macros', '0.1.2', 'MIT OR Apache-2.0'),
    'openssl_probe': ('vendored-crates:openssl-probe', 'openssl-probe', '0.2.2', 'MIT OR Apache-2.0'),
    'openssl_sys': ('vendored-crates:openssl-sys', 'openssl-sys', '0.9.118', 'MIT'),
    'p256': ('vendored-crates:p256', 'p256', '0.13.2', 'Apache-2.0 OR MIT'),
    'parity_scale_codec': ('vendored-crates:parity-scale-codec', 'parity-scale-codec', '3.8.0', 'Apache-2.0'),
    'parity_scale_codec_derive': ('vendored-crates:parity-scale-codec-derive', 'parity-scale-codec-derive', '3.8.0', 'Apache-2.0'),
    'paste': ('vendored-crates:paste', 'paste', '1.0.15', 'MIT OR Apache-2.0'),
    'pest': ('vendored-crates:pest', 'pest', '2.9.7', 'MIT OR Apache-2.0'),
    'pest_stack_guard': ('vendored-crates:pest_stack_guard', 'pest_stack_guard', '1.0.1', 'MIT OR Apache-2.0'),
    'phf': ('vendored-crates:phf', 'phf', '0.13.1', 'MIT'),
    'phf_generator': ('vendored-crates:phf_generator', 'phf_generator', '0.13.1', 'MIT'),
    'phf_macros': ('vendored-crates:phf_macros', 'phf_macros', '0.13.1', 'MIT'),
    'phf_shared': ('vendored-crates:phf_shared', 'phf_shared', '0.13.1', 'MIT'),
    'pin_project': ('vendored-crates:pin-project', 'pin-project', '1.2.0', 'Apache-2.0 OR MIT'),
    'pin_project_internal': ('vendored-crates:pin-project-internal', 'pin-project-internal', '1.2.0', 'Apache-2.0 OR MIT'),
    'pin_project_lite': ('vendored-crates:pin-project-lite', 'pin-project-lite', '0.2.19', 'Apache-2.0 OR MIT'),
    'pkcs8': ('vendored-crates:pkcs8', 'pkcs8', '0.10.2', 'Apache-2.0 OR MIT'),
    'pkg_config': ('vendored-crates:pkg-config', 'pkg-config', '0.3.34', 'MIT OR Apache-2.0'),
    'powerfmt': ('vendored-crates:powerfmt', 'powerfmt', '0.2.1', 'MIT OR Apache-2.0'),
    'ppv_lite86': ('vendored-crates:ppv-lite86', 'ppv-lite86', '0.2.21', 'MIT OR Apache-2.0'),
    'primeorder': ('vendored-crates:primeorder', 'primeorder', '0.13.6', 'Apache-2.0 OR MIT'),
    'primitive_types': ('vendored-crates:primitive-types', 'primitive-types', '0.12.2', 'MIT OR Apache-2.0'),
    'proc_macro_crate': ('vendored-crates:proc-macro-crate', 'proc-macro-crate', '3.5.0', 'MIT OR Apache-2.0'),
    'proc_macro_error3': ('vendored-crates:proc-macro-error3', 'proc-macro-error3', '3.0.1', 'MIT OR Apache-2.0'),
    'proc_macro_error_attr3': ('vendored-crates:proc-macro-error-attr3', 'proc-macro-error-attr3', '3.0.1', 'MIT OR Apache-2.0'),
    'proptest': ('vendored-crates:proptest', 'proptest', '1.12.0', 'MIT OR Apache-2.0'),
    'psm': ('vendored-crates:psm', 'psm', '0.1.32', 'MIT OR Apache-2.0'),
    'radium': ('vendored-crates:radium', 'radium', '0.7.0', 'MIT'),
    'rand': ('vendored-crates:rand', 'rand', '0.8.8', 'MIT OR Apache-2.0'),
    'rand_chacha': ('vendored-crates:rand_chacha', 'rand_chacha', '0.3.1', 'MIT OR Apache-2.0'),
    'rand_core': ('vendored-crates:rand_core', 'rand_core', '0.6.4', 'MIT OR Apache-2.0'),
    'rand_xorshift': ('vendored-crates:rand_xorshift', 'rand_xorshift', '0.5.0', 'MIT OR Apache-2.0'),
    'rapidhash': ('vendored-crates:rapidhash', 'rapidhash', '4.5.1', 'MIT OR Apache-2.0'),
    'ref_cast': ('vendored-crates:ref-cast', 'ref-cast', '1.0.27', 'MIT OR Apache-2.0'),
    'ref_cast_impl': ('vendored-crates:ref-cast-impl', 'ref-cast-impl', '1.0.27', 'MIT OR Apache-2.0'),
    'regex_syntax': ('vendored-crates:regex-syntax', 'regex-syntax', '0.8.12', 'MIT OR Apache-2.0'),
    'revm': ('vendored-crates:revm', 'revm', '41.0.0', 'MIT'),
    'revm_bytecode': ('vendored-crates:revm-bytecode', 'revm-bytecode', '41.0.0', 'MIT'),
    'revm_context': ('vendored-crates:revm-context', 'revm-context', '41.0.0', 'MIT'),
    'revm_context_interface': ('vendored-crates:revm-context-interface', 'revm-context-interface', '41.0.0', 'MIT'),
    'revm_database': ('vendored-crates:revm-database', 'revm-database', '41.0.0', 'MIT'),
    'revm_database_interface': ('vendored-crates:revm-database-interface', 'revm-database-interface', '41.0.0', 'MIT'),
    'revm_handler': ('vendored-crates:revm-handler', 'revm-handler', '41.0.0', 'MIT'),
    'revm_inspector': ('vendored-crates:revm-inspector', 'revm-inspector', '41.0.0', 'MIT'),
    'revm_interpreter': ('vendored-crates:revm-interpreter', 'revm-interpreter', '41.0.0', 'MIT'),
    'revm_precompile': ('vendored-crates:revm-precompile', 'revm-precompile', '41.0.0', 'MIT'),
    'revm_primitives': ('vendored-crates:revm-primitives', 'revm-primitives', '41.0.0', 'MIT'),
    'revm_state': ('vendored-crates:revm-state', 'revm-state', '41.0.0', 'MIT'),
    'rfc6979': ('vendored-crates:rfc6979', 'rfc6979', '0.4.0', 'Apache-2.0 OR MIT'),
    'ripemd': ('vendored-crates:ripemd', 'ripemd', '0.1.3', 'MIT OR Apache-2.0'),
    'rlp': ('vendored-crates:rlp', 'rlp', '0.5.2', 'MIT OR Apache-2.0'),
    'rmp': ('vendored-crates:rmp', 'rmp', '0.8.14', 'MIT'),
    'rmp_serde': ('vendored-crates:rmp-serde', 'rmp-serde', '1.3.0', 'MIT'),
    'ruint': ('vendored-crates:ruint', 'ruint', '1.21.1', 'MIT'),
    'ruint_macro': ('vendored-crates:ruint-macro', 'ruint-macro', '1.2.1', 'MIT'),
    'rustc_hash': ('vendored-crates:rustc-hash', 'rustc-hash', '2.1.5', 'Apache-2.0 OR MIT'),
    'rustc_hex': ('vendored-crates:rustc-hex', 'rustc-hex', '2.1.0', 'MIT/Apache-2.0'),
    'rustc_version': ('vendored-crates:rustc_version', 'rustc_version', '0.4.1', 'MIT OR Apache-2.0'),
    'rustversion': ('vendored-crates:rustversion', 'rustversion', '1.0.23', 'MIT OR Apache-2.0'),
    'schemars': ('vendored-crates:schemars', 'schemars', '1.2.3', 'MIT'),
    'sec1': ('vendored-crates:sec1', 'sec1', '0.7.3', 'Apache-2.0 OR MIT'),
    'secp256k1': ('vendored-crates:secp256k1', 'secp256k1', '0.31.1', 'CC0-1.0'),
    'secp256k1_sys': ('vendored-crates:secp256k1-sys', 'secp256k1-sys', '0.11.0', 'CC0-1.0'),
    'semver': ('vendored-crates:semver', 'semver', '1.0.28', 'MIT OR Apache-2.0'),
    'semver_parser': ('vendored-crates:semver-parser', 'semver-parser', '0.10.3', 'MIT/Apache-2.0'),
    'serde': ('vendored-crates:serde', 'serde', '1.0.229', 'MIT OR Apache-2.0'),
    'serde_core': ('vendored-crates:serde_core', 'serde_core', '1.0.229', 'MIT OR Apache-2.0'),
    'serde_derive': ('vendored-crates:serde_derive', 'serde_derive', '1.0.229', 'MIT OR Apache-2.0'),
    'serde_json': ('vendored-crates:serde_json', 'serde_json', '1.0.154', 'MIT OR Apache-2.0'),
    'serde_with': ('vendored-crates:serde_with', 'serde_with', '3.25.0', 'MIT OR Apache-2.0'),
    'serde_with_macros': ('vendored-crates:serde_with_macros', 'serde_with_macros', '3.25.0', 'MIT OR Apache-2.0'),
    'sha2': ('vendored-crates:sha2', 'sha2', '0.10.9', 'MIT OR Apache-2.0'),
    'sha3': ('vendored-crates:sha3', 'sha3', '0.11.0', 'MIT OR Apache-2.0'),
    'sha3_asm': ('vendored-crates:sha3-asm', 'sha3-asm', '0.1.9', 'BSD-3-Clause'),
    'shlex': ('vendored-crates:shlex', 'shlex', '2.0.1', 'MIT OR Apache-2.0'),
    'signature': ('vendored-crates:signature', 'signature', '2.2.0', 'Apache-2.0 OR MIT'),
    'siphasher': ('vendored-crates:siphasher', 'siphasher', '1.0.4', 'MIT OR Apache-2.0'),
    'slab': ('vendored-crates:slab', 'slab', '0.4.12', 'MIT'),
    'socket2': ('vendored-crates:socket2', 'socket2', '0.6.7', 'MIT OR Apache-2.0'),
    'spki': ('vendored-crates:spki', 'spki', '0.7.3', 'Apache-2.0 OR MIT'),
    'stacker': ('vendored-crates:stacker', 'stacker', '0.1.25', 'MIT OR Apache-2.0'),
    'static_assertions': ('vendored-crates:static_assertions', 'static_assertions', '1.1.0', 'MIT OR Apache-2.0'),
    'strsim': ('vendored-crates:strsim', 'strsim', '0.11.1', 'MIT'),
    'subtle': ('vendored-crates:subtle', 'subtle', '2.6.1', 'BSD-3-Clause'),
    'syn_solidity': ('vendored-crates:syn-solidity', 'syn-solidity', '1.7.3', 'MIT OR Apache-2.0'),
    'tap': ('vendored-crates:tap', 'tap', '1.0.1', 'MIT'),
    'thiserror': ('vendored-crates:thiserror', 'thiserror', '2.0.21', 'MIT OR Apache-2.0'),
    'thiserror_impl': ('vendored-crates:thiserror-impl', 'thiserror-impl', '2.0.21', 'MIT OR Apache-2.0'),
    'threadpool': ('vendored-crates:threadpool', 'threadpool', '1.8.1', 'MIT/Apache-2.0'),
    'tikv_jemalloc_sys': ('vendored-crates:tikv-jemalloc-sys', 'tikv-jemalloc-sys', '0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7', 'MIT/Apache-2.0'),
    'tikv_jemallocator': ('vendored-crates:tikv-jemallocator', 'tikv-jemallocator', '0.6.0', 'MIT/Apache-2.0'),
    'time': ('vendored-crates:time', 'time', '0.3.55', 'MIT OR Apache-2.0'),
    'time_core': ('vendored-crates:time-core', 'time-core', '0.1.9', 'MIT OR Apache-2.0'),
    'time_macros': ('vendored-crates:time-macros', 'time-macros', '0.2.32', 'MIT OR Apache-2.0'),
    'tinyvec': ('vendored-crates:tinyvec', 'tinyvec', '1.13.3', 'Zlib OR Apache-2.0 OR MIT'),
    'tokio': ('vendored-crates:tokio', 'tokio', '1.53.1', 'MIT'),
    'tokio_native_tls': ('vendored-crates:tokio-native-tls', 'tokio-native-tls', '0.3.1', 'MIT'),
    'tokio_util': ('vendored-crates:tokio-util', 'tokio-util', '0.7.20', 'MIT'),
    'toml_datetime': ('vendored-crates:toml_datetime', 'toml_datetime', '1.1.3+spec-1.1.0', 'MIT OR Apache-2.0'),
    'toml_edit': ('vendored-crates:toml_edit', 'toml_edit', '0.25.22+spec-1.1.0', 'MIT OR Apache-2.0'),
    'toml_parser': ('vendored-crates:toml_parser', 'toml_parser', '1.1.7+spec-1.1.0', 'MIT OR Apache-2.0'),
    'tower': ('vendored-crates:tower', 'tower', '0.4.13', 'MIT'),
    'tower_layer': ('vendored-crates:tower-layer', 'tower-layer', '0.3.3', 'MIT'),
    'tower_service': ('vendored-crates:tower-service', 'tower-service', '0.3.3', 'MIT'),
    'tracing': ('vendored-crates:tracing', 'tracing', '0.1.41', 'MIT'),
    'tracing_attributes': ('vendored-crates:tracing-attributes', 'tracing-attributes', '0.1.32', 'MIT'),
    'tracing_core': ('vendored-crates:tracing-core', 'tracing-core', '0.1.34', 'MIT'),
    'tracing_subscriber': ('vendored-crates:tracing-subscriber', 'tracing-subscriber', '0.2.25', 'MIT'),
    'try_lock': ('vendored-crates:try-lock', 'try-lock', '0.2.5', 'MIT'),
    'typenum': ('vendored-crates:typenum', 'typenum', '1.20.1', 'MIT OR Apache-2.0'),
    'ucd_trie': ('vendored-crates:ucd-trie', 'ucd-trie', '0.1.8', 'MIT OR Apache-2.0'),
    'uint': ('vendored-crates:uint', 'uint', '0.9.5', 'MIT OR Apache-2.0'),
    'unarray': ('vendored-crates:unarray', 'unarray', '0.1.4', 'MIT OR Apache-2.0'),
    'unicode_ident': ('vendored-crates:unicode-ident', 'unicode-ident', '1.0.27', '(MIT OR Apache-2.0) AND Unicode-3.0'),
    'unicode_segmentation': ('vendored-crates:unicode-segmentation', 'unicode-segmentation', '1.14.0', 'MIT OR Apache-2.0'),
    'unicode_xid': ('vendored-crates:unicode-xid', 'unicode-xid', '0.2.6', 'MIT OR Apache-2.0'),
    'valuable': ('vendored-crates:valuable', 'valuable', '0.1.1', 'MIT'),
    'vcpkg': ('vendored-crates:vcpkg', 'vcpkg', '0.2.15', 'MIT/Apache-2.0'),
    'version_check': ('vendored-crates:version_check', 'version_check', '0.9.5', 'MIT/Apache-2.0'),
    'want': ('vendored-crates:want', 'want', '0.3.2', 'MIT'),
    'winnow': ('vendored-crates:winnow', 'winnow', '1.0.5', 'MIT'),
    'wyz': ('vendored-crates:wyz', 'wyz', '0.5.1', 'MIT'),
    'zerocopy': ('vendored-crates:zerocopy', 'zerocopy', '0.8.66', 'BSD-2-Clause OR Apache-2.0 OR MIT'),
    'zeroize': ('vendored-crates:zeroize', 'zeroize', '1.9.2', 'Apache-2.0 OR MIT'),
    'zeroize_derive': ('vendored-crates:zeroize_derive', 'zeroize_derive', '1.5.0', 'Apache-2.0 OR MIT'),
    'zmij': ('vendored-crates:zmij', 'zmij', '1.0.23', 'MIT'),
}

LANE_VERSION_OVERRIDES = {
    ('lane_c16', 'cc'): '1.14.0',
    ('lane_c16', 'find-msvc-tools'): '0.1.18',
    ('lane_revm41_cgu1', 'autocfg'): '1.5.2',
    ('lane_revm41_cgu1', 'byteorder'): '1.5.1',
    ('lane_revm41_cgu1', 'bytes'): '1.12.2',
    ('lane_revm41_cgu1', 'cc'): '1.14.0',
    ('lane_revm41_cgu1', 'find-msvc-tools'): '0.1.18',
    ('lane_revm41_cgu1', 'getrandom'): '0.4.4',
    ('lane_revm41_cgu1', 'rand'): '0.10.5',
    ('lane_revm41_cgu1', 'rand_chacha'): '0.9.0',
    ('lane_revm41_cgu1', 'rand_core'): '0.10.1',
    ('lane_revm41_cgu1', 'serde'): '1.0.230',
    ('lane_revm41_cgu1', 'serde_core'): '1.0.230',
    ('lane_revm41_cgu1', 'serde_derive'): '1.0.230',
    ('lane_revm41_cgu1', 'tracing'): '0.1.44',
    ('lane_revm41_cgu1', 'tracing-core'): '0.1.36',
    ('lane_revm41_def', 'autocfg'): '1.5.2',
    ('lane_revm41_def', 'byteorder'): '1.5.1',
    ('lane_revm41_def', 'bytes'): '1.12.2',
    ('lane_revm41_def', 'cc'): '1.14.0',
    ('lane_revm41_def', 'find-msvc-tools'): '0.1.18',
    ('lane_revm41_def', 'getrandom'): '0.4.4',
    ('lane_revm41_def', 'rand'): '0.10.5',
    ('lane_revm41_def', 'rand_chacha'): '0.9.0',
    ('lane_revm41_def', 'rand_core'): '0.10.1',
    ('lane_revm41_def', 'serde'): '1.0.230',
    ('lane_revm41_def', 'serde_core'): '1.0.230',
    ('lane_revm41_def', 'serde_derive'): '1.0.230',
    ('lane_revm41_def', 'tracing'): '0.1.44',
    ('lane_revm41_def', 'tracing-core'): '0.1.36',
}

FIRST_PARTY_PREFIXES = (
    "base/", "l1/", "node/", "db/", "net_utils/", "info_server/",
    "evm_rpc/", "global_constants/", "bincode_fork/",
)

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, load_registry, relaxation_bytes  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def require(cond: bool, msg: str):
    if not cond:
        raise AssertionError(msg)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if "drop_in_place" in sym:
        return None
    if not sym.startswith("_ZN"):
        return None
    m_lt = re.match(r"^_ZN\d+_\$LT\$(?:\$RF\$(?:mut\$u20\$)?)?([^$]+)", sym)
    if m_lt:
        owner = m_lt.group(1)
        crate_id = owner.split("..", 1)[0]
    else:
        m = re.match(r"^_ZN(\d+)", sym)
        if not m:
            return None
        n = int(m.group(1))
        crate_id = sym[3 + len(m.group(1)):3 + len(m.group(1)) + n]
    if crate_id.startswith("hl_i3929_rshw4_") or crate_id in ("core", "alloc", "std", "T"):
        return None
    if sym.startswith(("_ZN4core", "_ZN5alloc", "_ZN3std")):
        return None
    return CRATE_META.get(crate_id)


def is_first_party_location(loc: str) -> bool:
    if "/home/ubuntu/hl/" in loc and "z_vendor/" not in loc and "z_forks/" not in loc:
        return True
    return loc.startswith(FIRST_PARTY_PREFIXES)


def object_functions_xindex(obj: bytes):
    if obj[:4] != b"\x7fELF":
        return
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shnum == 0:
        e_shnum = struct.unpack_from("<Q", obj, e_shoff + 32)[0]
    if e_shstrndx == 0xFFFF:
        e_shstrndx = struct.unpack_from("<I", obj, e_shoff + 44)[0]
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off, shstr_sz = shs[e_shstrndx][4], shs[e_shstrndx][5]
    shstr = obj[shstr_off:shstr_off + shstr_sz]
    symtab_i = next((i for i, s in enumerate(shs) if s[1] == 2), None)
    if symtab_i is None:
        return
    symtab = shs[symtab_i]
    strtab = shs[symtab[6]]
    strbytes = obj[strtab[4]:strtab[4] + strtab[5]]
    xindex_sh = next((s for s in shs if s[1] == 18 and s[6] == symtab_i), None)
    xindex = obj[xindex_sh[4]:xindex_sh[4] + xindex_sh[5]] if xindex_sh else None
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}

    syms_by_sec = {}
    for sym_i, pos in enumerate(range(symtab[4], symtab[4] + symtab[5], symtab[9])):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", obj, pos)
        if st_shndx == 0xFFFF and xindex is not None:
            st_shndx = struct.unpack_from("<I", xindex, sym_i * 4)[0]
        if (st_info & 0xF) == 2 and st_size > 0 and st_val == 0 and 0 < st_shndx < len(shs):
            end = strbytes.find(b"\x00", st_name)
            name = strbytes[st_name:end].decode("utf-8", "replace")
            syms_by_sec.setdefault(st_shndx, []).append(name)

    for sec_i, names in syms_by_sec.items():
        sh = shs[sec_i]
        if not (sh[2] & 0x4):
            continue
        sec_name_end = shstr.find(b"\x00", sh[0])
        sec_name = shstr[sh[0]:sec_name_end].decode("utf-8", "replace")
        if not sec_name.startswith(".text"):
            continue
        body = obj[sh[4]:sh[4] + sh[5]]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, pos)
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add))
        yield names, body, rels


def load_node115_elf(data: bytes):
    secs = {s["name"]: s for s in sections(data)}
    text, ro, dr, rd = secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".rela.dyn"]
    ro_va, ro_off, ro_end = ro["address"], ro["offset"], ro["address"] + ro["size"]
    dr_va, dr_off, dr_end = dr["address"], dr["offset"], dr["address"] + dr["size"]
    rel_map = {}
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_add
    loc_by_va = {}
    for off_va, ptr in rel_map.items():
        if dr_va <= off_va <= dr_end - 24 and ro_va <= ptr < ro_end:
            flen, line, col = struct.unpack_from("<QII", data, dr_off + (off_va - dr_va) + 8)
            if 6 <= flen <= 260 and 1 <= line <= 500000 and 1 <= col <= 5000 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b".rs") and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
    return text, loc_by_va, fdes, fde_by_start


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    t_va, t_off = text["address"], text["offset"]
    locs = []
    for r in relocations:
        if r.get("kind", r.get("type")) == 2:
            off = r["offset"]
            disp = struct.unpack_from("<i", data, t_off + (start - t_va) + off)[0]
            tva = start + off + disp - r["addend"]
            loc = loc_by_va.get(tva)
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def load_occupied_intervals(include_work_items: bool = True):
    intervals = []
    bw = load_registry(ROOT)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("id", "").startswith(WINDOW_PREFIX):
            continue
        intervals.append((w["start"], w["end"]))
    if include_work_items:
        wi_root = ROOT / "research/work-items"
        for p in sorted(wi_root.glob("*/*.json")):
            if p.parent.name == HERE.name or p.name == "licenses.json":
                continue
            try:
                d = json.loads(p.read_text())
            except Exception:
                continue
            rows = None
            if isinstance(d, dict):
                for key in ("windows", "entries", "records", "matches"):
                    if isinstance(d.get(key), list) and d[key] and isinstance(d[key][0], dict):
                        rows = d[key]
                        break
            elif isinstance(d, list) and d and isinstance(d[0], dict):
                rows = d
            if not rows:
                continue
            for w in rows:
                if is_target_disassembly(w):
                    continue
                s = w.get("start", w.get("start_va"))
                e = w.get("end", w.get("end_va"))
                if s is None or e is None:
                    continue
                if isinstance(s, str):
                    s = int(s, 16) if s.startswith("0x") else int(s)
                if isinstance(e, str):
                    e = int(e, 16) if e.startswith("0x") else int(e)
                if isinstance(s, int) and isinstance(e, int) and e > s:
                    digest_val = w.get("source_body_sha256", w.get("sha256", w.get("target_body_sha256")))
                    if (p, w.get("id"), s, e, digest_val) in placements:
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
    idx = bisect.bisect_right(merged, (s, float("inf")))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


def parse_templates_from_deps(deps_dirs):
    objs = []
    for lane_name, d in deps_dirs:
        found = sorted(d.glob("*.rcgu.o"))
        if not found:
            raise SystemExit(f"No *.rcgu.o files found in {d}")
        for o in found:
            objs.append((lane_name, o))
    templates = {}
    for lane_name, obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts = []
            masked = set()
            valid = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 23, 41, 42):
                    w = 4
                else:
                    valid = False
                    break
                rel_dicts.append({"offset": r_off, "width": w, "kind": r_typ, "addend": r_add})
                lo = max(0, r_off - 4) if r_typ in (19, 22, 41, 42) else r_off
                hi = min(len(body), r_off + 12) if r_typ == 19 else min(len(body), r_off + w)
                masked.update(range(lo, hi))
            if not valid:
                continue
            if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r["offset"], r["kind"], r["addend"]))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r["offset"], r["width"], r["kind"], r["addend"]) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                dep, crate, ver, lic = classify_symbol(sym)
                ver = LANE_VERSION_OVERRIDES.get((lane_name, crate), ver)
                templates[key] = {
                    "symbol": re.sub(r"\.llvm\.\d+$", "", sym),
                    "lane": lane_name,
                    "dependency": dep,
                    "crate": crate,
                    "crate_version": ver,
                    "license": lic,
                    "body": body,
                    "relocations": rel_dicts,
                    "masked": masked,
                }
    return templates


def resolve_relocations(body: bytes, tgt: bytes, rels: list):
    out = []
    for r in rels:
        rc = dict(r)
        k = r["kind"]
        if k in (19, 22):
            found = None
            for rn in TLS_RELAXATIONS:
                if relaxation_bytes(body, tgt, r["offset"], k, rn) is not None:
                    found = rn
                    break
            if not found:
                return None
            rc["relaxation"] = found
        elif k in (41, 42):
            for rn in RELAXATIONS:
                if relaxation_bytes(body, tgt, r["offset"], k, rn) is not None:
                    rc["relaxation"] = rn
                    break
        out.append(rc)
    return out


LANE_SPECS = [
    ("lane_ps", "w_ps", "-C save-temps"),
    ("lane_c16", "w_c16", "-C save-temps"),
    ("lane_revm41_def", "w_revm41", "-C save-temps"),
    ("lane_revm41_cgu1", "w_revm41", "-C save-temps -C codegen-units=1"),
]


def build_all_lanes(target_root: Path):
    out = []
    for lane_name, sub_dir, extra_flags in LANE_SPECS:
        lane_dir = target_root / lane_name
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(lane_dir)
        env["RUSTFLAGS"] = extra_flags
        subprocess.check_call(
            [
                "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                "--target", "x86_64-unknown-linux-gnu",
                "--manifest-path", str(HERE / "harness" / sub_dir / "Cargo.toml"),
            ],
            env=env,
        )
        out.append((lane_name, lane_dir / "x86_64-unknown-linux-gnu/release/deps"))
    return out


def generate(build_root: Path):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA256, "Target binary SHA-256 mismatch")
    text, loc_by_va, fdes, _ = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals(include_work_items=True)
    deps_dirs = [
        (lane_name, build_root / lane_name / "x86_64-unknown-linux-gnu/release/deps")
        for lane_name, _, _ in LANE_SPECS
    ]
    templates = parse_templates_from_deps(deps_dirs)

    fdes_by_len = {}
    for f in fdes:
        if f["section"] != ".text":
            continue
        s, e = f["start"], f["end"]
        if e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        fdes_by_len.setdefault(e - s, []).append((s, e))

    matched = {}
    rejected_loc = 0
    for tpl in templates.values():
        body = tpl["body"]
        sz = len(body)
        cands = fdes_by_len.get(sz)
        if not cands:
            continue
        unmasked_idx = [i for i in range(sz) if i not in tpl["masked"]]
        step = max(1, len(unmasked_idx) // 16)
        probe = [(unmasked_idx[k], body[unmasked_idx[k]]) for k in range(0, len(unmasked_idx), step)]
        for s, e in cands:
            if s in matched:
                continue
            off = t_off + (s - t_va)
            tgt = data[off:off + sz]
            if any(tgt[i] != b for i, b in probe):
                continue
            adj_rels = resolve_relocations(body, tgt, tpl["relocations"])
            if adj_rels is None:
                continue
            try:
                res = compare(body, tgt, adj_rels)
            except Exception:
                continue
            if not res["relocation_qualified"]:
                continue
            locs = check_location_proof(data, text, loc_by_va, s, adj_rels)
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, e, tpl, adj_rels, res, locs, sha(tgt))

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        require(rows[i][0] >= rows[i - 1][1], f"Internal overlap at {rows[i][0]:#x}")

    bodies_buf = bytearray()
    body_index = {}
    records = []
    by_crate_w = Counter()
    by_crate_b = Counter()
    by_lane_w = Counter()
    by_lane_b = Counter()
    tls_windows = 0
    tpoff32_windows = 0
    loc_proven_w = 0
    raw_equal_w = 0
    for s, e, tpl, adj_rels, res, locs, tsha in rows:
        body = tpl["body"]
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        nbytes = e - s
        by_crate_w[tpl["crate"]] += 1
        by_crate_b[tpl["crate"]] += nbytes
        by_lane_w[tpl["lane"]] += 1
        by_lane_b[tpl["lane"]] += nbytes
        if locs:
            loc_proven_w += 1
        if any("relaxation" in r for r in adj_rels):
            tls_windows += 1
        if any(r.get("kind") == 23 for r in adj_rels):
            tpoff32_windows += 1
        if res["raw_equal"]:
            raw_equal_w += 1
        records.append({
            "id": f"{WINDOW_PREFIX}{s:x}",
            "target": "node115",
            "component": "foundation",
            "dependency": "vendored-crates",
            "dependency_identity": tpl["dependency"],
            "crate": tpl["crate"],
            "crate_version": tpl["crate_version"],
            "license": tpl["license"],
            "lane": tpl["lane"],
            "source_kind": "published-crate rebuild",
            "start": s,
            "end": e,
            "bytes": nbytes,
            "raw_equal": res["raw_equal"],
            "raw_equal_bytes": res["raw_equal_bytes"],
            "relocation_qualified": True,
            "target_body_sha256": tsha,
            "source_symbol": tpl["symbol"],
            "source_body_sha256": bsha,
            "source_offset": boff,
            "source_body_len": blen,
            "relocations": adj_rels,
            "locations": locs,
        })

    bodies_bytes = bytes(bodies_buf)
    (HERE / "bodies.bin").write_bytes(bodies_bytes)
    total_bytes = sum(r["bytes"] for r in records)
    raw_bytes = sum(r["raw_equal_bytes"] for r in records)
    doc = {
        "schema_version": 1,
        "target": TARGET,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": 'opt-level=3, lto="thin", tikv-jemallocator=0.6.0 (lane_ps + lane_c16 + lane_revm41_def + lane_revm41_cgu1)',
        "component": "foundation",
        "dependency": "vendored-crates",
        "window_prefix": WINDOW_PREFIX,
        "window_count": len(records),
        "raw_equal_windows": raw_equal_w,
        "tls_relaxed_windows": tls_windows,
        "tpoff32_windows": tpoff32_windows,
        "location_proven_windows": loc_proven_w,
        "rejected_first_party_location": rejected_loc,
        "total_bytes": total_bytes,
        "raw_equal_bytes": raw_bytes,
        "unique_bodies": len(body_index),
        "bodies_sha256": sha(bodies_bytes),
        "by_crate": {
            c: {"windows": by_crate_w[c], "bytes": by_crate_b[c]}
            for c in sorted(by_crate_w)
        },
        "by_lane": {
            ln: {"windows": by_lane_w[ln], "bytes": by_lane_b[ln]}
            for ln in sorted(by_lane_w)
        },
        "records": records,
    }
    census_bytes = (json.dumps(doc, indent=2) + "\n").encode()
    (HERE / "census.json").write_bytes(census_bytes)
    print(
        f"Generated {len(records)} pure-vendor FDEs ({total_bytes:,} B, "
        f"{raw_bytes:,} raw-equal, {raw_equal_w} raw-equal FDEs, "
        f"{tls_windows} TLS-relaxed, {tpoff32_windows} TPOFF32, "
        f"{loc_proven_w} Location-proven, rejected_1p={rejected_loc})"
    )
    for c, info in doc["by_crate"].items():
        print(f"  crate {c:18s}: {info['windows']:4d} FDEs, {info['bytes']:8,d} B")
    for ln, info in doc["by_lane"].items():
        print(f"  lane  {ln:18s}: {info['windows']:4d} FDEs, {info['bytes']:8,d} B")


def verify(rebuild: bool = False):
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == TARGET_SHA256, "Target binary SHA-256 mismatch")
    doc = json.loads((HERE / "census.json").read_text())
    bodies = (HERE / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == TARGET_SHA256, "census.json target_sha256 mismatch")
    require(sha(bodies) == doc["bodies_sha256"], "bodies.bin SHA-256 mismatch")
    text, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text["address"], text["offset"]
    occupied = load_occupied_intervals(include_work_items=False)
    registered = {}
    for w in load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            registered.setdefault(w["id"], (w["start"], w["end"]))
    held = {}
    for wid, ext in registered.items():
        held.setdefault(ext, set()).add(wid)

    rebuilt_shas = None
    if rebuild:
        tdir = ROOT / "work/i3929/revm-serde-h2-vendor-wave4-verify"
        deps_dirs = build_all_lanes(tdir)
        rebuilt_templates = parse_templates_from_deps(deps_dirs)
        rebuilt_shas = {sha(t["body"]) for t in rebuilt_templates.values()}

    recs = doc["records"]
    require(len(recs) == doc["window_count"] and len(recs) > 0, "window_count mismatch")
    seen_ids = set()
    prev_end = -1
    total_b = raw_b = 0
    superseded = 0
    for r in recs:
        s, e = r["start"], r["end"]
        require(r["id"].startswith(WINDOW_PREFIX) and r["id"] not in seen_ids, f"bad id {r['id']}")
        seen_ids.add(r["id"])
        require(s >= prev_end, f"internal overlap at {hex(s)}")
        prev_end = e
        require(fde_by_start.get(s) == e, f"not exact FDE at {hex(s)}")
        if r["id"] in registered:
            require(registered[r["id"]] == (s, e), f"registered extent differs for {r['id']}")
            require(not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}")
        elif held.get((s, e)):
            superseded += 1
        else:
            require(not overlaps_any(occupied, s, e), f"occupied overlap at {hex(s)}")
        require(r["dependency"] == "vendored-crates" and r["component"] == "foundation", f"bad tag {r['id']}")
        require(classify_symbol(r["source_symbol"]) is not None, f"unclassified symbol {r['source_symbol']}")
        body = bodies[r["source_offset"]:r["source_offset"] + r["source_body_len"]]
        require(len(body) == e - s == r["bytes"], f"body len mismatch for {r['id']}")
        require(sha(body) == r["source_body_sha256"], f"body sha mismatch for {r['id']}")
        if rebuilt_shas is not None:
            require(r["source_body_sha256"] in rebuilt_shas, f"rebuilt body missing for {r['id']}")
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        require(sha(tgt) == r["target_body_sha256"], f"target sha mismatch for {r['id']}")
        res = compare(body, tgt, r["relocations"])
        require(res["relocation_qualified"], f"not reloc-qualified for {r['id']}")
        require(res["raw_equal_bytes"] == r["raw_equal_bytes"], f"raw_equal_bytes mismatch for {r['id']}")
        locs = check_location_proof(data, text, loc_by_va, s, r["relocations"])
        require(locs is not None and locs == r["locations"], f"location proof mismatch for {r['id']}")
        total_b += r["bytes"]
        raw_b += res["raw_equal_bytes"]
    require(total_b == doc["total_bytes"] and raw_b == doc["raw_equal_bytes"], "totals mismatch")
    print(
        f"VERIFIED: {len(recs)} FDEs, {total_b:,} B ({raw_b:,} raw-equal), "
        f"0 overlaps, 0 first-party leaks; {superseded} superseded by same-extent windows."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.generate:
        if not (args.generate / "lane_ps/x86_64-unknown-linux-gnu/release/deps").is_dir():
            build_all_lanes(args.generate)
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == "__main__":
    main()
