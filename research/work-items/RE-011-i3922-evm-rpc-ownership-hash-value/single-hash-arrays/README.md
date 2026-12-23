# RE-011 #3922 single-hash array admission

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `32ea2dd599615fc715e5befe9246e14a26161107`. Independent MIT Rust in
src/evm-rpc/src/handlers.rs and src/evm-rpc/tests/block_number_siblings_115.rs.

## Evidence

Change types: non-ui

Proof of change: The previous named-hash-dispatch packet in
RE-011-i3922-evm-rpc-ownership-count-map binds the object visitors.
This replay checks their map reads and the parallel positional poll
calls at original ELF VAs 0x2d03ea9 (eth_getBlockTransactionCountByHash),
0x2d09be8 (eth_getTransactionReceipt), 0x2d0b7e8 (eth_getTransactionByHash)
and 0x2d0e226 (eth_getSystemTxsByBlockHash). All four positional calls
reach 0x2d0fc60 then 0x1d6b6b0 then the same 0x298e150 as the map reads.

The parent replay verifies the array dispatch at 0x600628 and enclosing
close call. The collector 0x26944d0 stores bytes at rsp+0x20+index until
32, probes again, and passes 33 to the length error for another valid byte.
The byte reader calls 0x1d76380 then the number classifier 0x1d75ea0.
Nonnegative integers use tag 1. Negation yielding a negative value
selects tag 2 at 0x1d76008. Negative zero instead falls through to the
floating path with tag 0 at 0x1d76165. Only 1 and 2 reach the unsigned
payload comparisons against 256 at 0x1df157d and 0x1df1591. Thus valid
integer bytes retain order, negative integers fail the unsigned bound,
and decimals, exponents and negative zero fail the tag check.

Rust now shares the storage array conversion for these four routes only.
The storage scalar and hex paths retain their separate grammars.
target.log gives 15 actual .eh_frame ranges, complete body hashes,
selected original instructions, 17 direct edge checks and four immediate
checks. Each check rejects a single-byte mutation. Full linear decoding
does not imply complete CFG or exception coverage.

Test results: Before, the ordered array returned -32602 for a known
block whose hex key returned 0x1. After, 32 comparisons cover ordered
bytes spanning 0 to 255, block and transaction fixtures and an unknown hash
in both forms. The 96 invalid requests cover lengths 0, 31 and 33, integer
bounds, negative zero, floats, exponent, null, boolean, string and array
elements. The ordered fixture binds its exact count independently of the
hex response. Remaining response comparisons use the in-memory backend.

Runtime logs: tests.log and target.log contain offline excerpts. No node execution.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools
0.32 for the parent. For before apply only the test diff to the base
and run the dev command with `--test block_number_siblings_115`.

~~~sh
p=research/work-items/RE-011-i3922-evm-rpc-ownership-hash-value/single-hash-arrays
python3 -B "$p/replay.py" | diff - "$p/target.log"
python3 -B "$p/../replay.py" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --profile "$profile"
done
~~~

## Limits

The Rust length check rejects all extra elements. For an invalid 33rd
element the target can discard the probe error before closing. Exact
cursor position and resulting RPC behavior in that case are the next
question. Error data, other methods, backend identity, compiler and
whole ELF equivalence remain open. No masks, new byte windows or gate changes.
