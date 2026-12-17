# RE-015 node 115: base api_secrets optional-string accessor 0x154abf0 (relocation-qualified match)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: **foundation** (base crate). Found on the constants-p01 work list (issue 3909); the owner map in
RE-001-node115-constants-window-owners puts the 0x154xxxx region in base, not constants.

## Observed (records.json, recomputed by verify.py from the node)

- FDE 0x154abf0..0x154ad4d (349 B), no arguments besides the sret pointer. Its caller 0x154a8a0 reaches it through the GOT,
  tests the result for None and otherwise drops it, then builds an "aws s3 mv" command line (shlex join 0x15b0450) and runs
  it through the shell retry helper 0x1561970 with the label "shell::wait_retry".
- It forces the api_secrets LazyLock (GOT 0x64e0b40 -> cell 0x64f0210, Once at +0x1c0, vtable 0x63fdb38) and clones the
  Option<String> at payload offset +0x100 (None = i64::MIN in the capacity word). When the result is None it forces the
  build-mode LazyLock (state 0x64f01d8, cell 0x64f01c0, vtable 0x63fe250) and discards the value.

## Rebuild (harness/, verify.py --build; offline.log)

harness/base/src/api_secrets.rs aws_profile, rustc 1.95.0, opt-level 3, thin LTO, default codegen units, overflow checks,
base as a library crate called from a bin crate, linked with --emit-relocs:

    pub fn aws_profile() -> Option<String> {
        let profile = API_SECRETS.aws_profile.clone();
        if profile.is_none() {
            build_mode();
        }
        profile
    }

Result: 349/349 B long, **297 B raw-equal, every differing byte inside the 13 linker-emitted .rela.text fields**
(relocation-qualified). Equal operands: the api_secrets GOT slot, both Once vtables and their std Locations, the build-mode
statics, Once::call, memcpy and handle_error. Only the allocator entry differs (tikv-jemallocator 0.6.0 in the harness).
The first source shape tried compiled to this result.

## Inferred

- The names aws_profile, ApiSecrets, API_SECRETS and the field name are ours; the use by the s3 mv caller suggests an AWS
  profile or credential string. The stand-in struct is repr(C) to pin the field at +0x100; the rest is padding
  (layout constraints in RE-001-node115-foundation-settings).

## Unknown

- The real field name and the reason for the build-mode force on the None path.

## Reproduce

    python3 verify.py --check      (no compiler: recompute records.json from the node and ours.*)
    python3 verify.py --build      (cargo +1.95.0, rebuilds ours.bin / ours.json)
