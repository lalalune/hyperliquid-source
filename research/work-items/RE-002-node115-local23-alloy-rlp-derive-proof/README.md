# RE-002 #3929 · AccessListItem length errors in the #115 EIP-2930 reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `60f37a3dbb139b1a97a439870818732b3143ad35`. Scope is vendored-crates,
alloy-rlp-derive. Which length survives a malformed item and where does
the transaction reader put it?

## Findings

Both lengths survive. The [fields rebuild](../RE-005-i3907-rlp-flag-pair-rebuild/README.md)
identifies TxEip2930::rlp_decode_fields and the
[Vec rebuild](../RE-002-node115-tokio-alloy-trie-decoders/README.md)
identifies the access-list specialization. The
[earlier item study](../RE-002-node115-dep-vendored-crates-alloy-eip2930-proof/README.md)
locates the subtraction panic. This packet follows the separate unequal-length
edge through cleanup and across the direct call at 0x142f6ee.

* The fields reader saves its output in RBX and cursor in R14. After the input
  reader at 0x142f6a9, the nonzero R13 path passes RSP as output and R14 as
  cursor to 0x1430990. The short outer list advances the caller cursor before
  decoding items (0x1430b69).
* For a short item, 0x1430c48 checks the declared payload against available
  bytes. After the 20-byte address check, stack +0x78 holds that declaration
  and +0xb8 holds the available count after the item header. The short key
  list leaves the remaining count at +0x80. Empty keys take 0x1430f02.
  The key loop separately tests width 32 at 0x1430ea4.
* At 0x1430f40 the subtraction computes consumed bytes. Borrow goes to
  0x1431398. Inequality with the declaration goes to 0x1431318, where R14
  retains consumed across optional key cleanup (capacity times 32). The
  high 24 bits of RCX and low 40 bits reloaded from +0x78 recombine at
  0x14312b0. Both originate in the declaration. No length truncation follows
  from the two masks.
* The decoder stores four u64 words at 0x14309e2. The caller tests the
  low dword of the first and stages the other three at +0x80 through +0x97.
  The following offsets are relative to each function's output pointer.

| Meaning | Vec error | Fields error |
|---|---|---|
| Result marker | +0 = 1 | +0x68 = 0x8000000000000000 |
| ListLengthMismatch | +8 = 8 | +0 = 8 |
| expected | +0x10 | +8 |
| got | +0x18 | +0x10 |

The caller writes these before indirect cleanup via [R13+0x20]. On success
the decoder writes tag zero and the caller instead places the three Vec
words at +0x68, +0x70 and +0x78 (0x142f911). The marker thus occupies the
first access-list word on failure.

## Interpretation and limits

The independent source under `src/node115-db/vendor` supplies the names.
In alloy-eip2930-0.2.4/src/lib.rs the item derives RlpDecodable over Address
and Vec<B256>, and AccessList derives the Vec wrapper. In
alloy-rlp-derive-0.3.17/src/de.rs the generated reader measures the change in
remaining input after field decoding and reports expected then got.
alloy-rlp-0.3.17/src/error.rs lists this variant ninth. The consensus
2.1.1 eip2930.rs reader decodes input then access_list with error propagation.

For example, a short outer payload containing an item header declaring 21,
a 0x94-prefixed address and 0xc0 has 22 bytes after the item header.
The traced arithmetic predicts (8,21,22). Declaring 22 instead passes
the equality test. These are static deductions assuming normal returns and
callee-saved registers. No target execution or general Rust ABI claim.
The proc-macro manifest identifies a local build input only. Neither the
expansion pattern nor prior linked sections distinguish the target's derive
version, fork or equivalent handwritten logic. Cleanup targets and other
transaction variants remain outside this proof. No new byte or gate credit.

## Evidence

Change types: non-ui

Test results: macOS arm64, Python 3.12.14, pyelftools 0.33, Capstone 5.0.7
x86-64 Intel syntax. Shared HEAD advanced to
`660f3513f0eb6ac9aa17afcbc452ea161940ee8c` during work. Scoped git diff
against the baseline showed unchanged inputs. Replayed a temporary verifier
copy against the read-only repository. After import run from root with

```sh
p=research/work-items/RE-002-node115-local23-alloy-rlp-derive-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Proof of change: [verify.py](verify.py) checks the actual PC-relative FDE
starts and extents, both section hashes per pair and every raw byte against
the earlier linked outputs. No masks or catalogue difference lists.
1,850/1,850 and 2,649/2,649 agree. Selected instruction blocks constrain
the ABI. After hash checks, separate in-memory edits reverse JNE at
0x1430f5e and move the consumed store from +0x10 to +0x18 at 0x142f726.
The instruction checks rejected both.

Runtime logs: [offline.log](offline.log) records input hashes, comparisons,
decoded instructions and both failures. Shared doctor and verify logs reviewed.
Repository-wide checks were handled centrally.
