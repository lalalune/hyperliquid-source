# RE-015 #3921: how node #115 answers a /info request whose DEX name it refuses

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `d651bf0d8e`. No reference source for the node code.
- Claim status: observation for the reader results, the lookup rule and the error reply bytes
  (interpreted from #115 by `replay.py`); observation from static anchors for the path that
  joins them (closures, service, handler); observation for the info-api comparison.
- Scope included: the DEX-name readers of `meta` (`0x297b760`), `clearinghouseState`
  (`0x297bb50`) and `subAccounts` (`0x297acc0`); `PerpDexs::get_by_name` `0x446af70` (GOT
  `0x64e6a68`); the error path through the closures `0x2a54310`, `0x2a46df0`, `0x2a4b590`, the
  service body `0x29738e0` and the handler `0x2e3ed10`; the reply conversion `0x2b92590` and the
  JSON response `0x2e4a270`. info-api change: `dex_name_refused`, `InfoHttpResponse::service_error`
  and their use in the `meta`, `clearinghouseState` and `subAccounts` arms of `handler.rs`.
- Scope excluded: what the readers return for an accepted non-main DEX (info-api still answers
  the main-DEX state for it), `perpAnnotation` (`0x297bfa0` uses the same lookup on a coin name),
  `marginTable` (`0x297c430`), the 500 bodies info-api writes for state it does not load, byte
  identity, and every progress gate. No byte window is registered.

## Why

The previous packets (`RE-012-i3921-clearinghouse-state-by-dex`, `RE-012-i11361-sub-accounts`,
`RE-015-i3921-sub-account-replies-115`) found that these readers fail for an unknown DEX, but not
what the client receives, and info-api answered such a request with the main DEX's data and 200.
The batch-10 harness of `RE-015-node115-info-api-identity-batch-10` writes the error reply with an
empty body; that function (`0x2b92590`) is outside the matched handler body and its body was a
stand-in. This packet reads it from #115.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-dex-refusal-115
python3 "$p/verify.py"      # re-runs replay.py from #115, then the info-api test
bash "$p/controls.sh"       # five source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` runs code from the pinned ELF through `tools/x86_115.py` with the machine and
allocator of `RE-015-i3921-info-reply-bytes-115`; the ELF is read as data and never executed.
Served: jemalloc `malloc`/`realloc`/`sdallocx`, libc `mem*` and `bcmp`. Replaced by recording
stubs: the code that runs only after a successful lookup (`0x2b91f90` clearinghouseState reply
builder, `0x4716880` sub-account map, `0x2f18a60` meta projection). The DEX name String must be
freed exactly once with its capacity, on every path. Its stdout is `observations.txt`; it writes
`vectors.tsv` (27 rows).

## Evidence

All addresses are static VAs; instruction bytes are in `observations.txt`.

1. Readers. A name of 101 bytes or more fails with 0x158 before the lookup (`cmp r12, 0x65; jb`
   at `0x297b77b`/`0x297bb6e`, `cmp rcx, 0x64; jbe` at `0x297acfb`). Otherwise the result of
   `0x446af70` decides: tag 0x1a2 continues, any other tag is returned. `0x297bb50` returns
   `Result` with discriminant 1 and the tag at +0x10; the other two return the u16 tag at +0.
2. Lookup `0x446af70`, interpreted on a registry of four 0x510-byte rows (a row whose +0x378 word
   is i64::MIN, `abc`, `xyz`, another i64::MIN row). The empty name selects row 0 without a
   search. Any other name selects the first row whose +0x378 word is not i64::MIN and whose
   name (row +0x4a0 -> +8/+0x10) has the same length and bytes (`bcmp`); else 0x156. A prefix
   (`ab`), an extension (`abcd`), another case (`ABC`) and an unknown or 100-byte name fail.
   Identical results for the three readers: 3 accepted, 6 refused each (vectors.tsv).
3. Path to the HTTP status (static anchors):
   - The wrapper `0x29cddc0` calls the closure with its own output (`0x29cde4b`, `0x29ce5ec`);
     the clearinghouseState closure `0x2a46df0` stores the reader result at its output
     (`0x2a47268..0x2a472b8`), and `0x29787e0`/`0x2981e20` copy it into the poll result.
   - Service `0x29738e0`: clearinghouseState tests the discriminant (`0x2974e30`) and jumps to
     the error join (`0x2974e76`); meta and subAccounts compare the tag with 0x1a2 and jump to
     the same join (`0x2974c16`, `0x297471f`). The join stores output tag 0x39 (`0x29754f8`,
     `0x2975c0c`). It is the only store of 0x39 in the function.
   - Handler `0x2e3ed10`: tag 0x39 sets the error flag (`0x2e403ee`/`0x2e403f4`); otherwise the
     selector `0x2f00c30` runs. The error reply is tag 4 (`0x2e4072b`), status 500 exactly for
     tag 4, else 200 (`0x2e40827..0x2e40835`), and `0x2b92590` is called with that status
     (`0x2e40b10`). The error value is dropped (`0x2df6730` at `0x2e40749`).
4. Error reply, interpreted: `0x2b92590` with tag 4 calls `0x2e4a270`, which serializes `null`
   (the 4 bytes at `0x459f48`) into a 128-byte buffer and adds `Content-Type: application/json`
   (`0x453040`); the header key is the one of every 200 reply (0/29). Status 500 is written from
   the argument at `0x2b925b8`; a control run with 200 gives 200 with the same body. Live blocks
   afterwards: exactly body buffer, Bytes header, boxed body, header indices and entries.
   `0x2e4a270`'s serialization-failure path would answer 500 with `text/plain; charset=utf-8`
   (`0x61808c`); it is not reachable for `null`.

## Comparison with info-api

`src/info-api/tests/dex_refusal_115.rs` reads `vectors.tsv` and posts each case to
`InfoApiServer` with `perp_dexs = ["", "abc", "xyz"]`: 18 refused cases equal
`{status: 500, body: "null"}` and 9 accepted cases equal the main-DEX answer. Absent and `null`
`dex` still mean the main DEX, a mistyped one is still 422.

Before this change info-api answered all 27 cases with 200. After it, 27/27 agree.

Mutation controls: `replay.py` re-runs the readers with six patched instructions (the three
bounds, the skip rule, the length compare, the bcmp result) and the reply conversion with its tag
compare patched; each changes the vectors or the reply (`observations.txt`). `controls.sh` applies
five source faults to `handler.rs` (error body, no lookup refusal, prefix match, bound 101,
clearinghouseState without the check); each fails the test.

## Unknown and limits

- Whether the node's `dex` field accepts JSON `null` (info-api accepts it as the main DEX) is not
  tested here.
- For an accepted HIP-3 name the readers continue with that DEX's state; info-api has no
  per-DEX clearinghouse, meta or sub-account state and answers with the main DEX.
- Only the clearinghouseState and subAccounts closures were read for result forwarding; the meta
  closure `0x2a54310` is checked for its unconditional reader call only.
- No gate change requested.

Next question: the same refusal for `perpAnnotation` (`0x297bfa0`, coin name split into DEX and
coin) and `marginTable` (`0x297c430`, also refusing an unknown table id >= 50 with 0x16a).
