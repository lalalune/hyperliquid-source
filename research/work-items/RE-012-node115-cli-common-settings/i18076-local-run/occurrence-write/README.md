# RE-001 #18076 | Which store counts a repeated run option?

Node-runtime CLI, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 049c9fbd593557c357464c5db15d09bd1472f5d4. Linked ELF VAs.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and readelf 2.42.
The last two commands use the existing after-value dependency cache
and rustc 1.95.0. No captured execution.

    d=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run
    mkdir -p work/i18076
    python3 -B "$d/occurrence-write/check.py" >work/i18076/count.log
    cmp "$d/occurrence-write/count.log" work/i18076/count.log
    (cd "$d/occurrence-write" && sha256sum -c manifest.sha256)
    bash "$d/after-value/tests.sh" >work/i18076/new-tests
    cmp "$d/after-value/tests.log" work/i18076/new-tests

## Evidence

The prior index-growth replay stopped at two disjoint vectors. Here
0x163a21a loads the internal name pair and 0x163a239 resolves through
0x64e1ba8 to inc_occurrence_of. On empty map or exhausted lookup,
0x166766c writes one at stack +120. R8 points to stack +72. The
insert call at 0x16676bd saves this pointer in R15. On vacant insert,
0x16695e7 copies its +48 word to bucket end minus eight. R12 is
reloaded after possible reserve from map +0 (matcher +24). Both
stores use the control base minus 72 times slot as bucket end.

On an occupied match the length at -64 and bcmp of bytes via -72
select 0x166772c. The word at -8 increments in place. All ones
branches before the store to a call via 0x64df520. Its target
references 0x46eadd and sets ESI to 57. The raw range spans adjacent
text. No assumption about the formatted message is required.

## Implementation and comparison

count.log contains two full FDE comparisons to existing catalogue
target hashes (574 and 710 bytes), both last-bit mutations rejected,
and the overflow helper FDE. Six projected cases cover absent, zero,
one, two and the last two u64 counts. Moving the store back one word
would instead alias value length. The six source tests reproduced
after-value/tests.log. make doctor and make verify passed on the base.

## Results and limitations

Assumes normal helper returns, consistent key lookup and successful
insertion. No fresh source match, masks, allocator proof, local option
registration or acceptance gate. Next check whether the validator
reloads this bucket or a different use of its stack slot.
