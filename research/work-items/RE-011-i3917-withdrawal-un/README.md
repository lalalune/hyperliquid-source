# The u and n writer on the finished withdrawal path

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [map field](../RE-011-node115-bridge-identity-batch-12/) loads
finished_withdrawal_to_time and calls 0x52d9e60 at 0x5b68609.
That collector calls the tuple helper at 0x5324d90 from 0x52da140.
The helper restores registers and jumps to 0x5afd850 at 0x5324e72.
Other collectors use the same helper. Only the last writer counts.

Run `python3 research/work-items/RE-011-i3917-withdrawal-un/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Build the two-field part of the
[stake probe](../RE-008-i3928-stake-writers-115/) in a temporary
directory with keys u and n, a 20-byte Address model at +8 and a
word at +0. Compile offline without linking. The model leaves the
newtype call external. Its contents are outside the claim.

The 0x4223340 control differs at +167, the newtype name length.
Check the three object literals, the six call targets and every
one-byte mutation. 296/332 raw and 296/296 fixed bytes agree.
