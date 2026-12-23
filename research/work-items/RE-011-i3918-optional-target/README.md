# Which optional field does the transaction writer pass at +144?

RE-011 #3918, evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5b5f410+474 the writer takes the address at r14+144.
At +489 it calls 0x5b6bf30. This 313-byte function loads the two
bytes at 0x93e4a4 for named mode. They spell "to". The key path
calls 0x57cf860. A tag of one advances past the tag and tail-calls
0x4e2e850, the FixedBytes<20> writer in the [block evidence](../RE-011-node115-evm-block-writers/).
Its binary and string calls at +672 and +743 select 0x57cf4b0 and
0x57cf860. The absent path writes MessagePack nil (0xc0), with growth
at 0x5963650 and 0x5963a10.

The [Rust probe](probe.rs) isolates the field in a one-field request.
It models the binary delegate boundary only. The delegated body,
the rest of the transaction and execution semantics receive no credit.
The token writer at 0x293cfd0 has the same extent but uses length 12
for evm_contract. The negative control differs at fixed byte +34.

Run python3 research/work-items/RE-011-i3918-optional-target/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline check
pins all five targets and rejects 313 mutations. [Records](records.json)
show 293/313 raw and 293/293 fixed bytes equal. No node code runs.
Next check whether the adjacent value writer shares this field mode.
