# RE-005 #3912 GovVote ID, choice and direct nonce failures

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5234dbc6ac64568489cc2e3f462e0c35afdbd2ca. Static observations and
independent Rust projection. No captured code executed.

## Reproduce

From repository root run
`bash research/work-items/RE-005-node115-action-named-wire/gov-vote-inner/test.sh`.
This reruns the sibling gov-propose-inner evaluator and both locked offline
action-wire test profiles with the current source. tests.log gives versions,
source and lock hashes with checkout prefix removed. No new dependencies.
Inputs are synthetic, including the type and govVote strings supplied to the
serializer. The RE-015 evaluator models memcpy and exact reserve growth.

## Evidence

target.log lists ELF VA FDE ranges (exclusive ends), sizes, SHA-256 and
observed string and integer call bytes. In [0x24119f0,0x2411e4a) the
indirect call at 0x2411c18 resolves via 0x64e4d08 to 0x2eabb50. The setup
at 0x2411c08 passes capacity 66, input length 32 and zero in r8d. All
twelve observed ID strings have 66 bytes including 0x and leading zeros.
The map id key is inline. 0x2411c33 reads choice at +0x49. The optional
choice key at 0x2411c4e and label at 0x2411cbb are separate string calls.
The optional nonce key at 0x2411cdc precedes a load from +0x40 and a
direct call to 0x25e9f10 at 0x2411cf1.

Wire rows record map flag, case index and complete XYZ-prefixed output.
Stop rows give one-based call number, surviving length, argument (s hex
or u decimal) and raw failure triple. The probe checks each trace prefix
and tagged error after injecting a two-word failure. In-memory mutations
of the choice offset, nonce offset and final error branch changed results.

## Implementation and comparison

Previously GovVote had only whole-buffer encoding. Now the governance
writer in src/action-wire/src/user/msgpack/governance.rs exposes the
observed helper order and retains prior bytes on error. The existing
encode path uses this implementation too. tests/governance.rs compares
12/12 wires and 76/76 first errors per profile with exact arguments,
prefixes and opaque error forwarding. All three choices, zero and nonzero
IDs, five unsigned widths and both modes are represented. Successful
instruction traces agree with zero and 1024 spare bytes.

## Results and limitations

No native ABI, allocator failure, unwind, compiled identity, normalization,
placement or gate claim. The target input selector is restricted to valid
choices. Next establish how the parent dispatch supplies the tag and
variant strings to both governance serializers.
