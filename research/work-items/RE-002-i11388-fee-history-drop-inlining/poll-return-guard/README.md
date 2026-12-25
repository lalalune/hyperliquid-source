# RE-002 #11388 fee-history poll normal return guard

evm-rpc / reth-rpc-eth-types. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee25707c2ed283b3e1d045692fa0d934ae84e8aa. Independent MIT Rust.

## Reproduce

Run on Linux x86-64 from project root with work/ present

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/poll-return-guard
python3 "$d/replay.py" >work/finish.log && cmp work/finish.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Versions and raw ELF VA evidence in offline.log. Uses poll-owner-transfer's
FDE, dispatch, predecessor and build checks. Only finish.rs runs natively,
twice with rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C lto=thin.
No Cargo dependencies or captured execution.

## Evidence

The prior unwind tail tested +0x2f1 for nonzero and +0x10 for signed
positive. Normal return from the same poll (0x2a1fd20, 8013 bytes)
has different predicates. At 0x2a20872 rbx becomes T = 2^63. Equality
of r15 with T falls through to a call via slot 0x64e2230. Assuming
SysV callee preservation, rbx still holds T at 0x2a20941. That block
writes T to the staged first word and clears frame byte +0x2f2.
Only +0x2f1 equal to 1 and count at +0x10 outside {0,T} reach
0x2a20985. The indirect call uses +0x18, count times eight modulo
2^64 and zero. Its slot 0x64df4a0 relocates to 0x635de30, also used
by the unwind path. Release is an inferred role.

The other completed path at 0x2a20a54 clears +0x2f2 and bypasses
that call. Both copy rsp+0x200..+0x27f to the original rdi destination
and set frame +0x2f0 to 1. The short exit at 0x2a2047d writes only
T+1 to the destination's first word and sets +0x2f0 to 3. All paths
end the model just after 0x2a20af5, before stack restoration.

## Implementation and comparison

The static instruction walk and Rust projection compare 128 result bytes,
three frame bytes and call arguments. Inputs use distinct staged bytes
0..127, result fill 255, initial +0x2f2 value 77 and pointer token 12345.
Three entry points times 256 flags times seven counts include synthetic
states, signed boundaries and a nonzero count whose scaled size wraps
to zero. The two builds agree. Mutation witnesses cover flag equality,
sentinel exclusion, stride, vector destination and short-return state.

Assumes disjoint regions, preserved saved pointers, returning calls and
stable modeled inputs. No claim of reachability for every combination,
helper implementation, linked fork, full function or compiled byte identity.
No masks, registration or gate requested. Next identify the callee at
slot 0x64e2230 and its writes to the staged payload.
