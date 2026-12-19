# RE-012 #11361 · userToMultiSigSigners reads multi_sig_tracker

- Component ID: info-api / hl-node HTTP server
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `dafff869e19f96983ec01b5079cf00b0c3973dc7`
- Claim status: observation (anchors, interpreted writer), inference (row layout of a
  tree-backed map, noted below)
- Scope included: request 29 `userToMultiSigSigners` from the request arm to the JSON
  bytes. Excluded: the HTTP envelope after `0x2ef76e0`, locks, timing and tracing in
  the read closure, and how other actions change the tracker.

The ELF was read as data. Only the shared interpreter `tools/x86_115.py` ran its
instructions, and only reconstructed code ran on synthetic state over loopback.

## Evidence

All addresses are static virtual addresses. [`observations.txt`](observations.txt)
has every anchor, with its bytes and the FDE extents.

1. Request arm 29 (`0x29768c3`) copies the 20-byte user from request +8 and boxes a
   future with `0x297c880`. Outer vtable `0x64432b0` has poll `0x297d240`
   (relocation at `0x64432c8`). That boxes an inner future, vtable `0x64427e0`,
   poll `0x2979a80` (`0x64427f8`). The inner poll passes the state object +0x140 to
   the lock wrapper `0x29d47b0`, which calls the read closure `0x2a4d0e0` on both
   paths (`0x29d482a`, `0x29d4fce`).
2. The closure loads the state pointer at +0xb00 and the map at +0x4b88
   (`0x2a4d230`/`0x2a4d237`, repeated at `0x2a4d432`/`0x2a4d43a`). The wide state
   serializer writes the same +0x4b88 as the field `multi_sig_tracker`
   (`0x54822ac` → `0x5677130`, name at `0x92981b`, length 0x11). This is Exchange
   +0x4018 plus the +0xb70 offset already seen for the agent, vault and sub-account
   maps (RE-012-i11361-user-role, RE-012-i11361-agent-role) and the slot 35 field of
   RE-009-i11359-compact-multi-sig-tracker.
3. Lookup: a non-sentinel first word selects the two-span ring. `0x4554610` searches
   it, and rows are 56 bytes with the value at +24 (`0x2a4d576`, `0x2a4d57e`).
   Otherwise the tree path compares 20-byte keys at node +0x168 up to the u16 count
   at +0x246, and descends through +0x248 (`0x2a4d272` to `0x2a4d31e`).
4. A hit clones the member set with `0x245e760` if the count at value +16 is not
   zero, copies the threshold from value +24, and sets tag 1 (`0x2a4d636` to
   `0x2a4d66c`). A miss returns tag 0 (`0x2a4d61e`). No other state is read and no
   error path exists for a well-formed request. The reply is HTTP 200 either way.
5. The reply writer `0x2ef76e0` checks tag 1 (`0x2ef772c`) and calls the struct
   writer `0x2f19210`. Otherwise it writes `null` (`0x2ef776f`). `0x2f19210` writes
   `authorizedUsers` (`0x644669`, 15 bytes) from value +0 and `threshold`
   (`0x644678`, 9 bytes) from value +24.

## Interpreted writer

`replay.py` runs `0x2f19210` in `tools/x86_115.py` on 14 constructed values. The
set root is one leaf with keys at +8, stride 20, and the count at +0xe6, as for the
other Address sets (RE-009-i11359-compact-address-sets). Writer helpers
`0x2ebe440`, `0x2ebf720`, `0x2ecabd0`, `0x2ede1b0`, `0x2eabb50` and `0x2eac1f0` are
interpreted, not stubbed. Only `memcpy` is modelled. The cases cover an empty set,
one member, all-zero and all-0xff addresses, every hex digit, the 0x7f/0x80
boundary, ten members, and thresholds 0, 1, 10, 2^63 and 2^64-1.
[`vectors.tsv`](vectors.tsv) records the replies: members in set order as lowercase
`0x` strings, then an unquoted decimal threshold.

Corruption controls: 13 single-byte patches of target immediates, for the braces,
brackets, member and field commas, colons, the first quote, both key lengths and the
threshold offset. Each one changes or halts at least one interpreted reply.

## Implementation and comparison

- `http_server.rs` answers `userToMultiSigSigners` from `Ledgers::multi_sig`, the
  tracker that `convertToMultiSigUser` maintains (RE-010-i11358-multi-sig-users).
  A member set is a `BTreeSet<Address>`, so it has the same ascending byte order as
  the target set. A miss is `null` with HTTP 200. The request was HTTP 500 before.
- `the_multi_sig_signers_writer_matches_node_115` compares
  `info_api::response::extended::multisig_signers_json` with all 14 interpreted
  replies byte for byte, and checks `None` → `null`.
- `user_to_multi_sig_signers_reads_the_tracker_after_a_restart` converts an account
  in a signed block, with the members listed out of order. It persists and reopens
  the engine, then posts `/info`. The reply equals the interpreted row
  (`0x43…`, `0x44…`, threshold 2). A member and an unknown account give `null`.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
p=research/work-items/RE-012-i11361-user-to-multi-sig-signers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
git diff --exit-code -- "$p/vectors.tsv"
CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test block_actions --test info_state \
  --test info_request --test offline_server_and_state_api
```

[`offline.log`](offline.log) has the selected output.

## Results and limitations

- Covered: request 29's state read, miss, hit and JSON bytes on the 14 interpreted
  values. It is now answered from synchronized local state.
- Inference: the hit path was read for both map forms but interpreted for neither.
  The locks, timing and slow-call tracing of `0x2a4d0e0` were not modelled.
- The interpreted sets have one leaf root. Ten members, the limit at `0x3bf176d`,
  fit in one leaf. A multi-level set was not interpreted.
- The hl-node tracker only has what `convertToMultiSigUser` writes (see the limits
  of RE-010-i11358-multi-sig-users). Correct contents need the synchronized #115
  state. The w20 table row 29 (state reader "unknown", "500 unsupported") is
  superseded by this packet and left unedited.
- No progress gate is requested. Next: the other user-state requests of the issue,
  `subAccounts`, `userFees` and `userRateLimit`.
