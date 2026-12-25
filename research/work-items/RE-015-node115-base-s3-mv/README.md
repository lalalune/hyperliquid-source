# RE-015 node 115: base shell s3 mv 0x154a8a0 (unmatched same-extent candidate, partial)

Superseded on 2026-12-25: the window now uses the exact rebuild of
[RE-015-node115-base-s3-mv-result-retry](../RE-015-node115-base-s3-mv-result-retry/README.md). This packet keeps the earlier candidate.

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: **foundation** (base crate, shell module). Found on the constants-p01 work list (issue 3909).
The owner table gives no owner. The callee aws_profile 0x154abf0 is a registered base window (RE-015-node115-base-aws-profile),
and the retry callee 0x1561970 is the base sleep_retry instance also called by the curl handoff 0x1535d50.

## Observed (records.json, recomputed by verify.py from the node)

- FDE 0x154a8a0..0x154a9f7 (343 B). It calls aws_profile through the GOT and returns Ok(()) when the result is None
  (it drops a Some value). It then builds a five-element str slice "aws", "s3", "mv", src, dst. It calls the shlex
  join instance 0x15b0450 and maps a quote error through 0x14cca10. Otherwise it builds a 32-byte object at rsp+0x10:
  the String plus the byte 2 at +0x18. It calls 0x1561970 with that object, the 17 bytes "shell::wait_retry" and
  None for the sleep times. Then it drops the String.
- The node stores the object in this order: len (a load and store of the same slot, rsp+0x20), the mode byte, cap, ptr.

## Rebuild (harness/, build.sh, verify.py --build; offline.log)

rustc 1.95.0, opt-level 3, codegen-units 16, overflow checks, ThinLTO, linked with --emit-relocs.
harness/src/curl.rs, sleep_retry.rs and cadence.rs are copies of src/node115-base/src with one addition:
Prepared::wait routes the curl handoff through the same helper. From harness/src/shell.rs:

    #[inline]
    pub fn wait_retry(text: String, times: Option<[f64 slice]>) -> Result<()>
        builds WaitSpec with text and mode 2, then calls
        crate::sleep_retry::sleep_retry(move || wait(request), "shell::wait_retry", times) with request = the spec reference

    #[inline(never)]
    pub fn s3_mv(src, dst) -> Result<()>
        returns Ok(()) when aws_profile() is None,
        else wait_retry(join(["aws", "s3", "mv", src, dst])?, None)

aws_profile and wait are black_box stand-ins here, not the real bodies. join is shlex::try_join over the slice.

Result (records.json):

- 0x154a8a0: 343/343 B long, **283 B raw-equal, 12 relocation fields, not relocation-qualified**. The 14 differing
  non-relocation bytes (offsets 222..239) are the four stores that build the object. Ours stores cap, ptr, len, mode.
  The node stores len, mode, cap, ptr. Every other instruction is equal, and so are the three string operands and the label.
  The callees aws_profile, join, sleep_retry and the allocator differ, as expected from the stand-ins.
- Control 0x1535d50 (the curl handoff, already registered in RE-001-node115-foundation-curl-wait): with the shared helper
  it stays relocation-qualified (208 B raw-equal). So one helper shared by both callers fits both functions.
  Only 0x154a8a0 is registered from this packet.

## Inferred

- s3_mv and the curl handoff share one closure type, because both call the same sleep_retry instance 0x1561970.
  The real source therefore has one helper that builds the text-and-mode object and calls the retry loop.
- The names s3_mv, wait_retry, WaitSpec and join are ours.

## Unknown

- The source shape that gives the node store order. Earlier scratch probes (not reproduced in this packet) did not
  change the order: field order, struct literal order, a separate constructor, helpers in other crates,
  other join forms, a method taking self, and -Zinline-mir=no.

## Reproduce

    python3 verify.py --check      (no compiler: recompute records.json from the node and ours.*)
    python3 verify.py --build      (cargo and rustc 1.95.0; rebuilds ours.bin and ours.json)

No target binary, shell command or network operation was run.
