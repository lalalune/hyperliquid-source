RE-001 #115: <&ethabi::ParamType as Display>::fmt (0x16a1660)
==============================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 139 bytes (0x16a1660..0x16a16eb). The compiled `<&ParamType as Display>::fmt` (ethabi 18.0.0,
core's blanket `&T` impl with ethabi's `ParamType` Display and `Writer::write` inlined) has the FDE length, and
every byte outside the 7 relocation fields is equal (111 of 139).** Builds with 16 and 1 codegen units give the same
body (offline.log). The matcher names the callees: `<Writer>::write_for_abi` (0x169d050, already registered, see the
codegen comparison below), `<String as Display>::fmt` (0x169cb40, folded symbol; equal),
`core::fmt::write` (0x1680500; equal), `_rjem_sdallocx` and `_Unwind_Resume`.

Published-crate code (ethabi), registered with `dependency: vendored-crates` like write_for_abi; no first-party
credit.

Observations
------------

- Body: `String s = write_for_abi(*self, true)`, then `f.write_fmt` with the one-argument template at 0x43b857
  (`\xc0\x00`, i.e. "{}") and the String Display adapter, then the String is freed (also on unwind).
- The only reference is a `lea` at 0x16a1088 in 0x16a0ff0 (registered as action-wire field declaration String
  collection): `format!("{} {}", kind, name)` with template 0x444a44, where the kind argument is a `&&ParamType`.
- No other 139-byte FDE in #115 matches either this function or the by-value `<ParamType as Display>::fmt` that the
  same build emits (scan in this run; not retained as a script).

Negative result
---------------

- Control: the by-value `<ParamType as Display>::fmt` from the same build has the same length but 2 bytes differ
  outside relocations, first at 0xb (it does not load through self) (offline.log).

Reproduce
---------

    research/work-items/RE-001-node115-foundation-paramtype-display/build.sh BUILD/p16 16
    research/work-items/RE-001-node115-foundation-paramtype-display/build.sh BUILD/p1 1
    python3 research/work-items/RE-001-node115-foundation-paramtype-display/replay.py BUILD/p16 BUILD/p1
    python3 research/work-items/RE-001-node115-foundation-paramtype-display/replay.py --control BUILD/p16
    python3 research/work-items/RE-001-node115-foundation-paramtype-display/replay.py
    python3 research/work-items/RE-001-node115-foundation-paramtype-display/register.py

The harness Cargo.lock pins ethabi 18.0.0 (the other crate versions in it do not enter this body).
tests/test_foundation_paramtype_display_115.py rechecks the retained body against #115 without a build.

Writer comparison for #3906
---------------------------

The final record in the original two-build run was the single-unit result. That
run emitted a 1,266-byte writer for the 1,137-byte FDE at 0x169d050. Replaying
the 16-unit build separately recovered a 1,137-byte writer. Its unplaced SHA-256
is 3974a4e3b7d7ee2f2895751368de44971c462f466fb23bac80289817c40c82c7, the
same as the existing Wave 4 compiler body. The 961 bytes outside its 44
relocation fields agree with #115. This does not establish linked identity.
The formatter bytes and all five destinations are identical across builds.

The added writer-models.json contains both compiler models. Replay checks each
one, including the previously obscured difference in the writer edge. The
single-unit result remains in records.json. Neither window earns new credit.

For this independent check the offline cache lacked the pinned libc 0.2.192.
The scratch build used libc 0.2.191 with all other locked packages unchanged.
The original harness and lockfile remain intact. To reproduce that variation,
copy build.sh and harness to a fresh directory and run the following from it
before the two build commands above, using the copied build.sh.

    cargo +1.95.0 update -p libc --precise 0.2.191 --offline --manifest-path harness/Cargo.toml

See writer-check.log for the replay, by-value control and regression tests.
