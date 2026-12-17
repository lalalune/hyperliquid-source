# Node115 certificate caller and variant-zero digest

This logical source adapter composes the selected caller's supplied front-end
check with the existing nested-certificate decision, then checks the selected
parent digest, the domain-separated variant-zero block digest, and the two
saturating round increments in native order. Known mismatch tags are exposed;
a nested no-return condition stays distinct. The front-end closure receives the
same block, nested certificate and context, but its correctness is a caller
premise. Existing stake provider and signature primitive traits remain explicit;
no actual signature is verified by test stand-ins.

The variant-zero encoder accepts timestamp seconds and nanoseconds and
timeout rows in native iterator order. `Timestamp::from_packed_calendar`
projects the three native words observed by the #115 signing writers.
The encoder reuses the compact-u64 writer, `SigMap::entries` and Keccak
implementation. Date validation, container ABI, iterator validation,
allocation failure, wire decoding and complete consensus acceptance remain
outside this adapter. The caller supplies the nested certificate separately
from the variant-zero preimage. The [writer comparisons](../../research/work-items/RE-008-node115-consensus-writer-depth/README.md)
record the calendar layout and its three output paths.
