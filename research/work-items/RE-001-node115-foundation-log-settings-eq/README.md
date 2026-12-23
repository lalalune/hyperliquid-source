RE-001 #115: derived PartialEq of the base logger settings (0x1552ab0)
=====================================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 311 bytes (0x1552ab0..0x1552be7). The compiled function has the FDE's length and every byte outside
the 3 relocation fields is equal (299 bytes).** Builds with 16 and 1 codegen units give the same body (offline.log).
The 3 fields are RIP-relative GOT loads; the build names them `bcmp` and the #115 slot they reach, 0x64df9f8, is
`R_X86_64_GLOB_DAT bcmp@GLIBC_2.2.5` (readelf). No other function is referenced.

The source is the `LogSettings` definition already in
[src/node115-base/src/log_settings.rs](../../../src/node115-base/src/log_settings.rs) (same field order and types),
with `#[derive(Clone, Debug, PartialEq, Eq)]`:

    pub struct LogSettings {
        pub level: LogLevel,            // repr(u8) enum of 4 levels
        pub err_fln: Option<String>,
        pub stdout_fln: Option<String>,
        pub throttle: bool,
        pub log_to_stdout: bool,
        pub n_overflow_files: u32,
        pub custom_dir: Option<String>,
    }

Observations
------------

- Layout read from the body: the three `Option<String>` fields at +0x00, +0x18, +0x30 (None is the capacity niche
  0x8000000000000000), `n_overflow_files` at +0x48, the three one-byte fields at +0x4c..+0x4e. LLVM tests the
  scalar fields first, then the strings in declaration order with length compare plus `bcmp`.
- #115 calls the function directly from three sites, 0x1544bf1, 0x1544f6a and 0x1544fd3, all inside the unregistered
  function at 0x1544b80. The harness gives it three comparisons in one never-inlined function (`changed`); that
  is a build device so the comparison stays out of line, not a claim about the caller.
- The struct Debug impl (0x15528b0, 0x1544270) is registered elsewhere; this packet does not change those windows.
- Owner: `foundation`, the base crate logger settings (same type as the registered Debug windows).

Negative result
---------------

- `--features base/eq` makes `n_overflow_files` a `u64`: 313 bytes, 260 differ outside relocations, so the
  comparison is sensitive to the field types.

Reproduce
---------

    research/work-items/RE-001-node115-foundation-log-settings-eq/build.sh BUILD/ls16 16
    research/work-items/RE-001-node115-foundation-log-settings-eq/build.sh BUILD/ls1 1
    research/work-items/RE-001-node115-foundation-log-settings-eq/build.sh BUILD/lsc 16 --features base/eq
    python3 research/work-items/RE-001-node115-foundation-log-settings-eq/replay.py BUILD/ls16 BUILD/ls1
    python3 research/work-items/RE-001-node115-foundation-log-settings-eq/replay.py --control BUILD/lsc
    python3 research/work-items/RE-001-node115-foundation-log-settings-eq/replay.py
    python3 research/work-items/RE-001-node115-foundation-log-settings-eq/register.py

tests/test_foundation_log_settings_eq_115.py rechecks the retained body against #115 without a build.
