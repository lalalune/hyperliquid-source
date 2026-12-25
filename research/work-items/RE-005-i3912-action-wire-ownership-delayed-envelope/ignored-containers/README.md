# RE-005 #3912 DelayedAction ignored container boundaries

Action-wire Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 15878c18ae525195c8a4bf8f292153fc63e9f214.

## Reproduce

From repository root with work/ available run
`bash research/work-items/RE-005-i3912-action-wire-ownership-delayed-envelope/ignored-containers/replay.sh`.
validation.txt records offline locked debug tests, tool versions, source,
lock and target hashes, FDE bounds, raw instructions and fixture hashes.
Checkout prefix removed. The sibling scalar replay also checks both leaf
probes. Only independently built probes and tests run.

## Evidence

ELF VA 0x1f5afca calls [0x1d75560,0x1d75b4c). Dispatch table
0x5cf050 sends [ and { to 0x1d75648. On nesting, 0x1d75670 saves
the previous opener byte, with length at +16. The opener path clears
sil at 0x1d758c9. A scalar sets it at 0x1d75827. A matched close at
0x1d75932 consumes one byte, then returns on empty stack or reloads
the parent at 0x1d75954 with sil set. This explains why a mismatched
close following a child reports 7 or 8, while a closing byte immediately
after comma reenters value or key dispatch (10 or 17). The object key
call at 0x1d759f7 uses the same slot as ignored strings, 0x64e1328.
Missing colon gives 6, EOF before it gives 3, EOF after it gives 5.

## Implementation and comparison

Previously skip_ignored_scalar returned None for containers. New
skip_ignored_value in src/node115-signed-action-four-field/src/delayed_json.rs
uses an iterative stack and returns consumed width or syntax tag.
75 tests passed (73 before), including 4096 nested pairs. A separately
recursive projection of branch immediates matched 54680/54680 unique
inputs from prefix truncations and all byte substitutions with and without
suffixes. Swapping closers changed 35681 results. Scalar regressions overlap.
This is static semantic evidence only. No normalization, two-build identity,
registration or gate requested. Allocation, error positions, helper closure
and compiled identity remain open. Next connect the unknown-key call to
the enclosing map while keeping known field readers separate.
