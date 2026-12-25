# RE-010 #3925 • Construct the follower map from persisted rows

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component vaults. Base 6f2ec18bae054bb1498a9833923563c7be45ee9d.

## Evidence

Change types: non-ui
Proof of change: FollowerMap required a caller-selected representation and an already sorted deque. The checked conversion now reconstructs the common row builder. Comparing only a 16-byte key prefix or using a strict cutoff at 64 breaks the new test.
Test results: All 30 interpreted Vault reads agree with Rust on outcome and order. The 24 accepted records yield 800 hits and 48 misses. The six duplicate failures include two at 65 entries. Eight focused tests pass in both profiles and both builds of the two crates agree on all balances and queries.
Runtime logs: native.log records the exact target, FDE hashes and four instruction controls. maps.tsv records input specifications, Vault byte hashes, storage, sorted output and query results. offline.log contains versions, unmasked instruction bytes and test output.

### Observations

Both address maps (0x27b4939) and arrays of pairs (0x27e125a) reach
0x2da01c0 after all 48-byte values have been read by 0x1949fc0.
From two to twenty entries the sort call is at 0x2da0328 and from
21 at 0x2da033d. The adjacent-key loop compares the first 16 bytes
of 72-byte rows and a final four at +16. A duplicate produces
`duplicate key` before the storage choice. At 0x2da026f the unsigned
comparison against 64 takes the deque arm for counts up to 64.
Larger inputs reach the tree builder at 0x23afb20. Changing the
immediate at 0x2da0272 to 65 moves the same 65 entries into a deque.

For tree heights 1 and 2 the interpreter walks each node with values
at +0, keys at +0x218, count at +0x2f6, child pointers at +0x2f8.
The deque uses +24 for its value. Every [balance](../follower-balances/)
and both packed clocks are checked before expiry at 0x44acdc0 reads
the same map. Only a hit visits 0x15ed960. Misses return the epoch.

### Cases and limits

An ID i denotes a 20-byte key with byte zero equal to i % 2 and the
low 19 bytes equal to floor(i/2) in big-endian order. Array and map
inputs use a fraction i % 128, basis i + 25, net change -i, entry
7 ns and deposit 1000 + i ns past the epoch. Duration is 20 seconds.
A dash is an empty column. Query results are nanoseconds past the
epoch for all keys in returned order, then absent IDs 0 and 510.

The source preserves sorted keys, duplicate refusal and representation.
The precise sort implementation, allocation capacity and in-memory
tree shape remain outside the comparison. The interpreter uses the
[locus-vlt](../locus-vlt/) allocator, memory and error models. All
inputs are synthetic. No captured execution, binary equivalence or
gate change. The two-crate check links the current libraries offline.
It adds no production dependency or full checkpoint restore.

### Reproduce

Run from the repository root. The local replay writes only synthetic
MessagePack Vault inputs into the indicated work directory.

~~~bash
d=research/work-items/RE-010-node115-vault-withdrawal/follower-map
r=work/reviews01/followermap
target=work/reviews01/vaultwire/target
mkdir -p "$r"
python3 -B "$d/followers.py" "$r/input" >"$r/confirm.tsv" 2>"$r/confirm.log"
cmp "$d/maps.tsv" "$r/confirm.tsv"
cmp "$d/native.log" "$r/confirm.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
a=(--target-dir "$target" --offline --locked)
for profile in dev release; do
    cargo test --manifest-path src/vaults/Cargo.toml "${a[@]}" --profile "$profile" --test follower_map_115 --test persisted_lockups_115 --test follower_lockup_leap_second --test follower_equity_projection_115 --test follower_state_summary_115 --test relationship_equity_helper_115
    for lib in vaults node115-abci; do
        cargo build --manifest-path "src/$lib/Cargo.toml" "${a[@]}" --profile "$profile" --lib
    done
done
cargo clippy --manifest-path src/vaults/Cargo.toml "${a[@]}" --test follower_map_115 --no-deps
for profile in debug release; do
    dir="$target/$profile"
    rustc --edition=2021 "$d/join.rs" --extern node115_abci="$dir/libnode115_abci.rlib" --extern vaults="$dir/libvaults.rlib" -L dependency="$dir/deps" -o "$r/join-$profile"
    "$r/join-$profile" "$r/input"
done
~~~

The dev follower_map_115 test exits 101 on the initial base (missing
conversion) and after either independent substitution in TryFrom,
`< 64` for `<= 64` or `pair[0].0[..16] == pair[1].0[..16]` for the full-key
comparison. The initial base had an unrelated reader-overlap replay.log
pin mismatch. The current base includes the upstream fix. Neither crate
changed between these bases. Clippy reports one existing argument-count
warning in amount.rs. Cargo build paths are omitted.
