# RE-002 #11388 delegated fee-history error cleanup

evm-rpc / info-api, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 451aceb54b5651c424bf141cdfd434959c3328a5. MIT.

## Reproduce

From repository root on Linux x86-64 with work/ present

```sh
p=research/work-items/RE-002-i11388-fee-history-drop-inlining/delegated-error-cleanup
python3 "$p/replay.py" >work/cleanup.log && cmp work/cleanup.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See offline.log for tool versions, ELF VA bytes, FDE headers and table data.
Uses poll-owner-transfer replay and its two-build helper with rustc
+1.95.0 --edition=2021 -O -C overflow-checks=yes -C lto=thin.
Standalone probes only, no Cargo dependencies or captured execution.

## Evidence

poll-error-result left the tag 9 cleanup opaque. Existing catalogue entry
node115-xcopy-5bdd8a0 compares the helper separately. At 0x5bdc8e1
the constructor reloads the byte. For 0..36 the BT at 0x5bdc8f4 skips
the call for 3,15,21,27,34,36. All other values in this domain reach
0x5bdd8a0 via 0x5bdc8fd. Both 36-entry tables (0x941c04 and 0x600f64)
resolve to equal function-relative offsets across the two 388-byte FDEs.
The tag 9 entry targets 0x5bdd8c2, popping three registers and returning
without a payload read. This closes the normal cleanup assumption for
the invalid block range path with unchanged tag.

## Implementation and comparison

Given entry to that common tail, only 29,30,31 can reach the tail jump
through slot 0x64df4a0 to 0x635de30. For 29 and 30, nonzero +8 supplies
RSI and +16 supplies RDI. For 31 these shift to +16 and +24. EDX is
zero. Release is inferred. The static walk compares call events against
independent cleanup.rs over all 37 tags and 16 combinations of zero,
one, high bit and all ones at +8 and +16 with token 555 at +24.

## Results and limitations

Both builds agreed, 592/592 matched. A flipped mask bit, swapped table
entries, two changed payload offsets and an inverted branch were rejected.
No claim every tag reaches the common tail, or that synthetic payloads
are valid objects. Excludes allocator behavior, exception paths and
other entry points. No compiled masks, new registration or gate proposed.
Next trace the formatting failure edge at 0x5bdcc90 and its cleanup.
