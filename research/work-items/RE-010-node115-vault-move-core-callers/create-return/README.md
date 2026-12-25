# RE-010 vaults — how does creation consume the initial move?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2c805381113feb492106d1a1f7125d14f4204835`. Independent Rust in
`src/vaults/src/lifecycle.rs` and `src/vaults/tests/create_return_115.rs`.

## Reproduce

From the root run
`bash research/work-items/RE-010-node115-vault-move-core-callers/create-return/replay.sh`.
See offline.txt for versions, input hashes, FDEs, relocations, bytes and Cargo
results. Only reconstructed Rust runs. The callback interruption test catches
two intentional panics on stderr. The last test summary is a required failure
in a disposable copy with the rejection copy shortened to two bytes.

## Evidence

Observed ELF VAs inside 0x44ae320..0x44ae805. RBX saves the output.
At 0x44ae58e the result and candidate are rsp+180 and rsp+c8 (hex).
The call via 0x64e7bb0 returns to a full qword comparison with
0x8000000000000019. Equality forwards seven 16-byte lanes from result
+10..80 to the same offsets of output and sets status 1 before calling
0x44e0b60 on the candidate. Otherwise 0x44ae679 stages the head, seven
lanes and a qword followed by three lanes at rsp+238..2e8. After the
0x44e1250 call on that image, memcpy via 0x64df508 transfers b8 bytes
from the candidate into output+8 and the status becomes zero.

## Implementation and comparison

Previously validation stopped before consuming the deposit result. Now
finish_initial_move accepts initialized images, including opaque inactive
bytes. Cleanup roles are inferred from the existing vault_new_115 vectors.
Tests join the move writer to both returns and check status and helper
selection on 112/112 post-validation rows, 56 per arm. All 64 one-bit
alternatives take the unequal branch. Synthetic interruptions check store
order only. The truncated-copy mutant fails two tests.

## Results and limitations

No native pointer ownership, helper internals, unwind reconstruction,
two-build or byte equivalence claim. No masks, window or gate requested.
Next trace the earlier validation exits and their conditional releases.
