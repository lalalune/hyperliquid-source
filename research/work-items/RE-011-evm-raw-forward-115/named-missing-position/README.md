# RE-011 #3922 Named transaction missing field

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a45a3c985f1f66708a8227a61883899971ffeb14. Independent MIT Rust in
src/evm-rpc/src/handlers.rs, tests/forward_params.rs and
src/node115-raw-response-translation/lib.rs. Existing lock and dependencies.

## Evidence

offline.log gives ELF VAs, FDE sizes, body hashes, focused instruction bytes,
relative slots and format records. The '{' path calls 0x16ffb20 then
0x1707920. End of map with empty slot branches at 0x1707cf1 to 0x1707d42.
The name at 0x47e5b2 and format at 0x4325c4 feed 0x1742090.
0x5c53f00 looks for a position suffix absent from this message. The
0x5c5425c path initializes both position words to zero. The parser keeps
the error in the second word while 0x1700a10 consumes the closing brace
at 0x1700a96. With null first word and successful close, 0x1707e42
selects that original error and 0x1707fbc fixes the position via 0x173ed60.

0x17009c0 supplies the params reader cursor to 0x5c56920, then 0x5c54800
stores line and column at +24 and +32. See RE-014-node115-json-error-position
for the selected LF reverse-search/count dispatch premise. The poll calls
0x173f9b0 at 0x16b43f8. Nonzero line selects 0x449418 with message,
line and column. Tag zero displays the string via 0x5c54ea3. The call at
0x173fa91 carries -32602, Invalid params and the result to 0x17024e0.
See sibling missing-forward-argument for category, quoting and envelope.
Infer positions relative to the raw object including the consumed brace.

## Replay and limits

From repository root on Linux x86-64, versions and build flags in offline.log.
For before.json run with --before against the base with this packet present
and retain the final line. Only rebuilt Rust runs. No network or target execution.

    p=research/work-items/RE-011-evm-raw-forward-115
    q=$p/named-missing-position
    python3 -B $q/check.py >/tmp/named.log
    cmp /tmp/named.log $q/offline.log
    for x in $p/{forward-arguments,missing-forward-argument} research/work-items/RE-016-node115-raw-response-translation/response-method-envelope; do python3 -B $x/check.py; done
    for m in evm-rpc node115-raw-response-translation; do for opt in '' --release; do cargo test --offline --locked $opt --manifest-path src/$m/Cargo.toml; done; done

123 mismatches before, zero after for 120 objects and three batches.
Changing a column template byte breaks all comparisons. The probe asserts
zero forwarded transactions. Prior 1603, 32 and 1301 projections passed on
the new source digests. Both crates passed 28 tests each per profile.
No compiled match, normalization, registration or gate. Unknown-field
skip success and upstream raw slice preservation are premises. Next resolve
duplicate key cursor and earlier invalid value precedence.
