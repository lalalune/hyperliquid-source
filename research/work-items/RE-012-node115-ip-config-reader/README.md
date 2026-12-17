RE-012 | IP limiter config reader 0x47735e0 rebuilt (relocation-qualified)
======================================================================

Network transport, Linux x86-64 node 115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable was only read statically (objdump, Python).

Status: matches, relocation-qualified. The committed workspace builds a
function of the same extent as 0x47735e0..0x477390a (810 / 810 bytes).
724 bytes are raw-equal. The 86 differing bytes all lie inside 25
relocation fields taken from the rebuild link (--emit-relocs), not from node
bytes. The fields bind one-to-one to node referents and the LSDA call-site
tables are equal (records.json, offline.log). New window:
node115-fp-ip-config-reader-47735e0.

## What the function is

The initial reader of the IP limiter alert configuration
(RE-012-node115-ip-config-file) is the node115-base generic document reader
(base/src/u.rs), instantiated in the net-utils unit for
AlertConfig { bucket_limit_mult_threshold: u64 }. Its only caller is
0x477dffa. Bindings (records.json):

| field | rebuild referent | node referent |
| --- | --- | --- |
| GOT call | boundary::expand (stand-in) | 0x1500c10 path expander |
| GOT call | boundary::is_file (stand-in) | 0x1500d20 regular-file probe |
| GOT call | alloc::fmt::format_inner | 0x141e3a0 |
| direct call | anyhow::Error::msg | 0x4775b40 |
| GOT call | std Components::next_back | 0x5cab560 |
| literal | rmp (3 bytes, equal) | 0x7e15be |
| direct call | OsStr::eq_ignore_ascii_case::<&str> | 0x159fca0 |
| GOT call | std fs::read inner / read_to_string inner | 0x5ca4d50 / 0x5ca4940 |
| direct call | serde_json from_trait | 0x47798c0 |
| direct call | rmp_serde Deserializer::any_inner | 0x4761d30 |
| direct calls | four map_err closures | 0x4773b10, 0x4773a90, 0x47739c0, 0x4773910 |
| GOT call | sdallocx (5 sites) | 0x635de30 |

The three read-only data referents share 17, 2 and 3 leading bytes with the
node referents: the missing-file template, the single-argument template and
rmp.

## Observations that fixed the source (offline.log has the builds)

* Third argument. The caller passes rdx and the entry overwrites it without
  reading it: the hidden Location argument of track_caller
  (RE-016-path-loader-115 saw the same at 0x422e410).
* serde_json raw_value. The JSON branch stores six words before
  from_trait: slice, index, raw-buffering start and the str again. Without
  the feature the rebuild writes one zero word (no_raw_value: 801 bytes).
* rmp depth 32. The decoder record stores word 0x20 at +0x22. from_slice
  gives 0x400. A helper that calls Deserializer::from_read_ref and
  set_max_depth(32), the form other node 115 msgpack decoders use, gives 0x20.
  The same three statements written inline in the reader change inlining
  (inline_depth: 896 bytes). Plain from_slice gives 800 bytes.
* The comparison is not inlined. 0x159fca0 is byte-identical to the
  rebuild OsStr::eq_ignore_ascii_case::<&str> (321 bytes). The node calls it
  directly from about twenty sites. The harness adds three other
  extension checks (model::ext_a..ext_c), so the instance is not a
  single-use local. With one user, ThinLTO inlines it
  and the reader grows to 896 bytes (single_user).
* Result shape. "let value = ...?; Ok(value)" in both branches gives the
  node two separate Ok tails (a short je into xor r14d). With map_err as
  the tail expression the tails merge or move: 814 bytes and one 6-byte je
  (tail_json), 787 (tail_rmp), 800 (tail_both).

## Inference and limits

* expand and is_file are link-time stand-ins (boundary crate). Only their
  call boundary is compared. Their bodies are other windows.
* The generic belongs to node115-base. This instance (net-utils unit,
  net-utils AlertConfig) is credited to transport, like the earlier
  RE-012-node115-ip-config-file attribution of 0x47735e0.
* The four closures are not credited. Their normalized listings still differ
  in 2 to 4 lines (0x4773a90 is already registered as a foundation FDE twin).
* src/net-utils/src/rate_config/file.rs keeps its simpler read_config.
  The packet model/src/lib.rs is the build-backed source of 0x47735e0.

## Replay

    d=$(mktemp -d)
    RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" CARGO_TARGET_DIR=$d cargo +1.95.0 build \
      --manifest-path research/work-items/RE-012-node115-ip-config-reader/Cargo.toml --offline --locked --release
    python3 -B research/work-items/RE-012-node115-ip-config-reader/check.py $d
    python3 -B -m unittest tests/test_transport_ip_config_reader_115.py

variants.py WORKDIR rebuilds the named variants in scratch copies and prints
their extents and differing listing lines (offline.log).

check.py regenerates records.json and rebuilt.hex from the build and
requires both to equal the committed files (--write rewrites them).
