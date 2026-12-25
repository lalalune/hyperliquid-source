# RE-002 #3929 · Node #115 balanceOf calldata and paired address inputs

Component `vendored-crates`, alloy-sol-macro-expander consumer comparison.
Base `acfbcad1c2be4fd8e89034cbe6b57f96a8541a33`. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses and field offsets below are hexadecimal ELF VAs and byte offsets.

Which of the two adjacent 20-byte inputs reaches the generated-call-shaped
payload in the plain EVM path? The [handler study](../RE-002-i11389-revm-h2-lead-owners/README.md)
lists the callers. The [transfer study](../RE-002-i11389-erc20-transfer-encode/README.md)
covers a separate 68-byte encoder. This packet follows two calls into the
36-byte construction and its enclosing record.

## Observations

* In FDE 4353990, the row stride is 158 and the byte at row+12c must
  equal one on this path. Both e8 calls (4353a74 and 4353adc) pass
  RDX = rsp+38 with bytes copied from entry RCX+84. RCX = rsp+4c
  points first to a copy of row+12d, then to a copy of entry RCX+70.
  The second call follows a tag-one check on the first output. The
  sources are 16+4 byte loads, including the unaligned row tail at +13d.
* In 4345480, entry RCX and RDX pass through R14 and R15 into stack
  slots +30 and +28 respectively. On allocation success, 4345a66
  stores 70 a0 82 31 into a 36-byte allocation. Stores construct
  twelve zero bytes followed by the RCX input at rsp+30c. The verifier
  propagates byte labels through the split copies into rsp+1430 and
  the first word of a temporary buffer. Initial word count zero and
  capacity one bypass growth. The incremented count shifted by five
  gives 32 decimal bytes for memcpy at 4345c70 into output+4.
* For equal length and capacity and an even pointer, the descriptor
  at rsp+a00 contains 64040e8, pointer, length 24 hex and pointer OR 1.
  It moves to rsp+1460. A separate tag byte 1 and the RDX input go to
  rsp+152c and +152d. The 120-byte (hex) memcpy at 434601a from
  rsp+1430 to rsp+c60 places these at +110, +1dc and +1dd relative
  to RSI (rsp+b80) at the call to 443c1c0. These offsets distinguish
  the constant-per-pair address from the changing calldata argument.

## Interpretation and limits

The layout agrees with a balanceOf(address) query with a common call
destination. The signature is inferred. Selector collisions, manual
encoding and other expanders remain possible. The return declaration in
probe.rs is a comparison choice and cannot be deduced from calldata.
The independent precompile's vendor directory provides MIT OR Apache-2.0
alloy-sol-macro-expander 1.8.1. Its src/expand/function.rs lines 69–71
and 186–205 generate the selector and SolCall tokenization, using the
first four digest bytes in src/utils.rs. alloy-sol-types 1.7.3
src/types/function.rs lines 122–133 prefixes the encoded sequence.
These are local build inputs. Neither the original declaration nor
the node's macro dependency, version or fork is established.

The static check uses selected MOV runs, instruction checks and relocation
lookups on the successful path. It assumes normal SysV register preservation,
distinct live allocations, ordinary memcpy and no intervening alias writes.
It reads three indexed pcrel FDE headers directly and decodes prefixes from
their starts. No masks, rebuilt machine-code comparisons, function coverage
or gate credit. The allocator bodies, descriptor dispatch and subsequent
validation remain open. A next check is to trace the returned word through
the two result branches.

## Evidence

Change types: non-ui

Test results: On the base above, macOS arm64, Python 3.12.14, Capstone
5.0.7 x86-64 detail, pyelftools 0.33 and rustc 1.95.0, the native MIT
probe produced three matching vectors. Cargo used the precompile's local
patches and a temporary copy of its lockfile, offline with one job.
Only the probe ran. Vendor warnings did not prevent compilation.
The shared doctor and verify logs were reviewed. No broad
suite rerun or captured execution.

Proof of change: Two caller bindings and the downstream descriptor placement
are now checked against #115. Changing the displacement at 4345aa1 from
10 to 0f in memory preserves the selector and length but changes exactly
decimal offsets 32–35 of the ramp vector. The label check rejects it
independently of the ELF digest.

Runtime logs: [offline.log](offline.log) contains the static checks and
control. [vectors.txt](vectors.txt) is native probe stdout. From repo root
run the first two commands after setting p to replay the static comparison.
The following pair rebuilds the source oracle independently.

```sh
p=research/work-items/RE-002-node115-local23-alloy-sol-macro-expander-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
python3 -B "$p/probe.py" >work/probe.out 2>work/probe.err
diff -u "$p/vectors.txt" work/probe.out
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
