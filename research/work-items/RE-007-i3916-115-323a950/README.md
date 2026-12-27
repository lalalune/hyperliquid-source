# RE-007 #3916 · ReferenceOracle map values and partial cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. The [inventory](../RE-007-node115-risk-function-inventory/inventory.tsv)
ties the reader to struct ReferenceOracle. [baseline.log](baseline.log) preserves the
reader line from [guard-drop](../RE-007-risk-reference-oracle-guard-drop/offline.log).
That packet identified the complete-value destructor. The 9,507-byte candidate
remains 191 bytes short. This check resolves the separate partial-map unwind path.

## Observations

FDE 0x11d8c5c covers [0x323a950,0x323cf32). The signed offsets at 0x6f56d0
are relative to the table base loaded at 0x323b26a. Each of the first four
arms compares its slot to 0x8000000000000001. Inequality branches to a
duplicate-field diagnostic. Its pointer and length identify the key independently
of declaration order. Equality reaches the value call with rdi = rsp+0x110,
rsi = r14. edx is zero for roc and zero-extended byte [r14+0x24] otherwise.

| Index | Diagnostic key | Compared slot | Value site → destination | Other site to same destination | Cleanup site → destination |
|---|---|---|---|---|---|
| 0 | ktm | rsp+0x260 | 0x323ac0c → 0x31e31c0 | 0x323b54e | 0x323cf1f → 0x3021080 |
| 1 | utl | rsp+0x2a0 | 0x323b30d → 0x32df8a0 | 0x323b969 | 0x323cef9 → 0x3031880 |
| 2 | roc | r15 | 0x323b3d3 → 0x3319ce0 | 0x323bd1a | 0x323ced3 → 0x3032e70 |
| 3 | pxdg | rsp+0x280 | 0x323b48e → 0x335e990 | 0x323c4df | 0x323ceba → 0x3030230 |

LSDA 0x2a6410 covers all four value calls with [0x323abab,0x323b493),
action 0, pad 0x323ce73. It copies a word of eight bytes and two single
bytes from stack offsets 0x10, 7, 8 to 0x78, 0x80, 0x81 and sets r14b
and r13b to one. The duplicate paths do this before calling 0x3046740.
Their row [0x323c9e5,0x323cb6f) instead selects 0x323ce6e, which saves
the exception and jumps directly to 0x323ce9e. The common tests skip
each sentinel slot and also skip utl or ktm if r13b or r14b respectively
is zero. The roc test uses r15 but passes rsp+0x78. Each skip lands
immediately after its own call. The tail passes the saved exception to
0x63f0a50. [offline.log](offline.log) records the checked instruction bytes.

## Interpretation and limits

The sentinel acts as absent for these edges. With both flags set, partial
cleanup visits present fields in pxdg, roc, utl, ktm order. This reverses
the field order of the complete-value drop. The Rust host model checks
lexical destruction for all 16 abstract masks against the decoded branch
structure assuming returning destructors and preserved callee-saved registers.
This does not establish reachability of every mask at each site, private types,
other unwind paths, helper internals or the meaning of the edx flag.
No reader rebuild, normalization, new window or gate credit. Next compare
these two pad entries against the candidate object's LSDA before placement.

## Evidence

From the repository root with Python 3.12.14, Capstone 5.0.7 and rustc
1.95.0 (59807616e), run in a fresh scratch directory under work as below.
Only the independent host model runs. The original host was macOS arm64.
The compiler reported SDK cache warnings but exited successfully.

```sh
p=research/work-items/RE-007-i3916-115-323a950
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
mkdir -p work
t=$(mktemp -d work/i3916.XXXXXX)
rustup run 1.95.0 rustc --edition=2021 "$p/order.rs" -o "$t/order"
"$t/order" > "$t/model"
python3 -B "$p/replay.py" < "$t/model" > "$t/log"
cmp "$p/offline.log" "$t/log"
```

Replay hashes the input then checks the FDE, selected LSDA rows, table,
diagnostic strings, calls and cleanup branches. After the digest check it
independently swaps two table entries, redirects the value row to the
other pad and flips a bit in the roc drop displacement. All three fail.
