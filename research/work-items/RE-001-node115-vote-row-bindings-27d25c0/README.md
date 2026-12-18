# RE-001 #3906 · Which keys do 0x27d25c0 and 0x27de2f0 read?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 367470a24c. Static evidence only. No new windows, changes to earlier
evidence or gate claims.

## Result

The two MessagePack sequence visitors use **UserAndNonce and UniqueKeyState**.
The RE-008-alt-vote-trackers census lists a layout representative with a Hash32
key and ValidatorState value at both addresses. The same build emits another
instance with identical text but different relocation symbols. Its UserNonce
key and UniqueKeyState value agree with both the target's type descriptors and
the code reached through the tuple and cleanup calls.

### Observations

All addresses are ELF VAs. The dispatcher at 0x1b76a80 calls these three visitors.

| Call | Visitor | Path |
|---|---|---|
| 0x1b76bb5 | 0x278a360 | Map, direct key and value calls at 0x278a476 and 0x278a4aa |
| 0x1b76c63 | [0x27d25c0, 0x27d2966) | Array, call at 0x27d26c5 to 0x190b2c0 |
| 0x1b76f78 | [0x27de2f0, 0x27de677) | Copied bytes, tuple rejection helper 0x2648f20 |

The direct calls from the map agree with the calls at 0x190b487 and 0x190b68a
from the array's tuple reader. Key reader 0x1a62250 loads 0x641d080 at
0x1a638cd. The relocated pointer gives `struct UserAndNonce with 2 elements`.
Value reader 0x1b5f110 loads 0x641f8b0 at 0x1b602ba, giving
`struct UniqueKeyState with 2 elements`. References to u, n, qst and vts are
in offline.log. The copied-byte arm shares the builder and cleanup calls.
Its existence does not establish a successful decode from a byte sequence.

| Resolved helper | Target bytes | Hash32 model bytes | UserNonce model raw equal | UserNonce equal outside fields |
|---|---:|---:|---:|---:|
| Tuple reader 0x190b2c0 | 2941 | 3642 | 2801 | 2793/2793 |
| Vec element cleanup 0x2325700 | 196 | 934 | 170 | 168/168 |
| Pair cleanup 0x277c050 | 115 | 155 | 95 | 95/95 |

The alternative raises matched helper sites from 3 to 6 for the array and
4 to 6 for copied bytes, out of 7 each. Both visitors call 0x2da0390. That
482-byte builder remains unmatched in this build at 472 and 485 bytes
respectively for Hash32 and UserNonce. The shorter call path through the map
is corroboration only. UserNonce is a model name. Exact generic arguments,
the concrete vote type and whole-program link identities remain unresolved.

### A second discriminator at 0x27dc4a0 and 0x2803180

Dispatcher 0x1a6bdc0 calls the map at 0x27bd5e0 and two sequence visitors
[0x2803180, 0x28034a7) and [0x27dc4a0, 0x27dc7e9). The array calls
0x1924490. Both this tuple reader and the map call 0x1adafa0 and
0x1c2a830. The latter references `struct ValueState with 2 elements`
and calls 0x1b07aa0 and 0x1b39270.

- 0x1b07aa0 calls 0x27c8a90, which loads NoVoter, and 0x27ebcd0 and
  0x27e3610. All three match the NoVoter and Time row model.
- 0x1b39270 calls 0x279ec10. Its key reader 0x17bf4a0 stores 20 twice,
  with the second path reaching a hex or bytes formatter through
  0x17f9100 and vtable 0x64366f0. Its value reader 0x17db330 references
  `tuple struct Time with 1 element`.

Of the three compiled candidates for each sequence, only
`ValueState<Address, NoVoter, Time>` matches the entire pair drop at
0x277a9b0, 126/154 raw and 126/126 outside seven fields. The two-CValidator
model measures 158 bytes. The Validator and Signature model has the right
length but differs in eight non-field bytes. This supports the timed layout.
The exact wrapper of the 20-byte key and generic source names remain inferred.

## Comparison scope and controls

The fixed sample is all 56 RE-008-alt-vote-trackers census starts in
[0x27c7750, 0x28182e0). They have 35 distinct compiled text hashes.
The comparison replays each full FDE once, including those with shared
sources. The 90 candidate comparisons count combinations of target and
compiled Rows instance. They give no extra byte credit.

- 41,567/44,998 raw bytes agree. All 41,510 bytes outside 872 four-byte
  PC32, PLT32 and GOTPCREL fields with addend -4 agree. Both text shifts
  and a non-field flip fail per visitor. A low-bit change in each field
  survives masking but changes its decoded destination.
- The object FDE identifies its LSDA via relocation. All 3,068 bytes
  agree, including 60 and 76 for the two sequence arms. A one-byte LSDA
  shift fails for each. CFI agrees allowing trailing source DW_CFA_nop
  padding. CIE comparison resolves the personality slot separately.
- comparison.json records callers, CFI, LSDA, displacements, destinations,
  source names, helper hashes and first differing offsets for equal-length
  misses. The call scan checks instruction boundaries from containing FDE
  starts. It finds one direct caller site per visitor. Indirect callers
  and tail jumps are outside the scan.
- Across candidates 145 of 250 distinct helper address and symbol pairs
  qualify at 97 target starts. Another 97 pairs differ in length and
  eight have other byte differences. A qualifying pair requires the source
  symbol's own full body, matching unmasked bytes and the RE-008 operand
  checks. Those checks leave deeper destinations open. The score excludes
  data, unwind resume, allocator and panic slots. The checker verifies the
  fixed slot addresses and names, duplicate-key and type literals, and
  value.rs line 1096 column 17. Source file path prefixes differ.
- An asterisk in offline.log identifies the prior census label. At
  0x280b3a0 another instance also matches more helper sites. A higher
  count alone cannot establish a type. Next distinguish the L1Hash and
  AbciDigest models by tracing the enclosing tracker through 0x194e2a0.

## Reproduction

From the repository root on Linux x86-64 with Python assertions, pyelftools,
Capstone, GNU c++filt, rustc 1.95.0 and cached locked dependencies. check.sh
builds the unmodified MIT RE-008 harness twice with ThinLTO, overflow checks,
v0 symbols and saved objects. The checker compares each run to the same
record and compares both logs. No captured code or harness binary runs.

```sh
p=research/work-items/RE-001-node115-vote-row-bindings-27d25c0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/vote-rows.log
cmp "$p/offline.log" work/vote-rows.log
```

Initial capture used `python3 -B "$p/verify.py" "$deps" --write` where deps is
the first build's x86_64-unknown-linux-gnu/release/deps directory.
