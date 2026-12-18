# RE-001 #3929 · RPC throttle retention in both map representations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 42f46792e2. Consensus allocation, rust-alloc dependency.
Can one Rust predicate reproduce the loop bodies in S3 rows 19242 and
21857, both with empty attribution? This extends the static policy
evidence in [RPC throttle expiry](../RE-001-node115-rpc-throttle-expiry/README.md)
with independent compiler comparisons. ELF VAs have exclusive ends.

## Evidence

The full .text E8/E9 scan with instruction alignment from caller FDE
starts finds one direct call each. The caller at 0x2e098e0 references
node/src/consensus/mempool.rs line 909 column 13 at 0x2e0c62a. It calls
the deque path at 0x2e0fa75 and the tree path at 0x2e0fc16. At 0x2e0fddf
it references the 27 bytes at 0x6172ba, "Pruned rpc request throttle".

At 0x24c1e90..0x24c26cc the first traversal loads a timestamp at
row +64, uses 30.0 from 0x458cd8, and compares the computed deadline
to the supplied time. Signed date and unsigned time comparisons lead
to the inclusive keep branch at 0x24c20d3. On expiry, the comparison
against 1 at 0x24c20dd controls collection only. Output consists of
the leading 32 bytes and a qword from +32. The second traversal repeats
the flag test at 0x24c23b4 and compacts survivors in 96-byte units.
The assertion Location at 0x64315c0 identifies vec_deque/mod.rs 971:9.

At 0x239be50..0x239c25a the tree iterator uses separate keys and
64-byte values. The comparison at 0x239c14c reads the flag at value
+56. The growth call at 0x239c17c uses the same slot as both deque
pushes. Removal at 0x239c1e4 calls 0x1d5cdd0. Both representations
call the duration helper at 0x15ed960 and chrono helpers at 0x162a9a0
and 0x16290d0. The three words at 0x4679d0 agree with the compiled
maximum timestamp. The growth slot 0x64e5118 resolves to 0x5962770,
which agrees with the separate vecdeque-growth-link packet including
alignment 8, width 40 and finish_grow at 0x5963650.

## Inference and comparison

probe.rs uses an inline by-value deadline helper, retains equality,
and collects diagnostics only for expired rows whose flag is set.
The hybrid map, byte set, field names and opaque bytes are layout
models. keys.rs supplies the shared vector specialization.
The probe assumes valid maps and booleans. The cadence and the
owner's conversion between representations remain outside scope.

| Function | Equal raw bytes | Equal outside fields | Fields |
|---|---:|---:|---:|
| 0x239be50 ExtractIf::next | 998/1034 | 998/998 | 9 |
| 0x24c1e90 VecDeque::retain_mut | 1973/2108 | 1972/1972 | 34 |
| 0x1d5cdd0 remove_kv_tracking | 889/897 | 889/889 | 2 |
| 0x24aea60 truncate guard | 100/116 | 100/100 | 4 |

Only the first two rows enter dep-rust-alloc-02. Each is the sole
same-size FDE matching outside fields. Neither is raw-equal. The two
compiler sections in bodies.bin total 2971/3142 raw and 2970/2970
outside 43 four-byte PC32, PLT32 and GOTPCREL fields. Addends are -4,
except 0 and +4 for offsets into the timestamp. census.json preserves
each field, destination, symbol, counts and unwind bytes. CFI agrees
after trimming trailing zero padding. The two tree functions have no
LSDA. Deque and guard exception tables agree over 68 and 24 bytes.

Removing the inline hint leaves 226 differences outside fields in
the same-size deque function. Short bodies and changed opcodes fail.
All 43 one-bit operand redirects survive masking and fail destination
checks. The expiry packet tests deadline equality and diagnostic flags.
Two deeper callees remain open in this build. The drop at 0x24716c0
has 14 differences outside fields, and remove_leaf_kv at 0x1d4a390
builds to 3337 versus 954 bytes. No helper credit, indirect-call
census, personality, runtime body or whole-ELF identity claim. No gate
change. Next test the leaf removal split across codegen units.

## Reproduce

From the repository root with Python 3.12, pyelftools 0.33, Capstone
5.0.7 and rustc 1.95.0 on Linux x86-64, run

```sh
p=research/work-items/RE-001-node115-throttle-retain
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_node115_rpc_throttle_expiry
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The verifier builds the locked bridge-retain-predicates support crate
offline with chrono 0.4.38 and four jobs. The two rustc builds use
edition 2024, -O, overflow checks, 16 codegen units and ThinLTO with
linking suppressed. Selected objects must agree. No target or probe
execution. Use --generate --register and then make catalogue to
refresh the evidence and registry. See offline.log for compact output.
