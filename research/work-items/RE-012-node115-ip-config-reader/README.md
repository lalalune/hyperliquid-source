RE-012 | IP limiter config readers 0x47735e0 and 0x50dd140 rebuilt (relocation-qualified)
=========================================================================================

Network transport, Linux x86-64 node 115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured executable was only read statically (objdump, Python).

Status: matches, relocation-qualified, four windows. The committed workspace
builds both instances of the reader and two closures of the second one:

| node extent | bytes | raw-equal | relocation fields | window |
| --- | ---: | ---: | ---: | --- |
| 0x47735e0..0x477390a | 810 | 725 | 25 | node115-fp-ip-config-reader-47735e0 |
| 0x50dd140..0x50dd46a | 810 | 724 | 25 | node115-fp-ip-config-reader-50dd140 |
| 0x50dd470..0x50dd4e3 | 115 | 85 | 8 | node115-fp-ip-config-reader-50dd470 |
| 0x50dd570..0x50dd610 | 160 | 122 | 10 | node115-fp-ip-config-reader-50dd570 |

All differing bytes lie inside relocation fields taken from the rebuild link
(--emit-relocs), not from node bytes. In every record the fields bind
one-to-one to node referents and the LSDA call-site tables are equal
(records.json, offline.log). The three windows at 0x50dd... are new; the
0x47735e0 window (landed in fc8d7039fc) is rebound to the rebuilt bytes of
this build.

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

## The reload instance

0x50dd140 has the same normalized listing as 0x47735e0 but its own callees
(closures 0x50dd470..0x50dd610, JSON entry 0x5257fc0, decoder 0x526d450). Its
only caller is the multiplier refresh at 0x57d335e. The workspace reproduces
the second instance with a second crate (reload) that declares its own
identical AlertConfig. With the same type the two crates share one instance
(one read_from_file symbol in the link), so the node has two distinct
instantiations. Which crate owns the reload copy is an inference.

The closures of the reload instance are the build's own closures of that
instance (bound through its relocation fields in check.py). The read failure
closure references the read template (13 equal bytes). The rmp failure closure
references the rmp_from_slice template (23 equal bytes) and a 7-entry jump
table whose targets, relative to the function start, are equal in both
binaries. 0x50dd4f0 and 0x50dd610 (read_to_string and JSON failure) are
already registered (node115-fp-rateconfig-*) and are not credited here. The
closures of the first instance (0x4773910, 0x47739c0, 0x4773b10) still differ:
the node passes the io::Error drop a pointer (lea) where the rebuild passes
the promoted value (mov). In the node that drop_in_place is address-taken
(vtables 0x6496808, 0x6496828).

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
* The generic belongs to node115-base. Both instances (AlertConfig of the
  IP limiter; initial load and the refresh at 0x57d32a0) are credited to
  transport, like the earlier RE-012-node115-ip-config-file and
  RE-012-node115-rate-reload attributions.
* The closures of the first instance are not credited (see above;
  0x4773a90 is already registered as a foundation FDE twin).
* src/net-utils/src/rate_config/file.rs keeps its simpler read_config.
  The packet model/src/lib.rs is the build-backed source of 0x47735e0.

## Replay

    d=$(mktemp -d)
    RUSTFLAGS="-C link-arg=-Wl,--emit-relocs" CARGO_TARGET_DIR=$d cargo +1.95.0 build \
      --manifest-path research/work-items/RE-012-node115-ip-config-reader/Cargo.toml --offline --locked --release
    python3 -B research/work-items/RE-012-node115-ip-config-reader/check.py $d
    python3 -B -m unittest tests/test_transport_ip_config_reader_115.py

variants.py WORKDIR rebuilds the named variants in scratch copies and prints
their extents and differing listing lines (offline.log). Both instances
change together under a variant; it reports the first read_from_file symbol.

check.py regenerates records.json and rebuilt.hex from the build and
requires both to equal the committed files (--write rewrites them).
