# RE-010 #3917 · Validator epoch finalization after a stake change

Component `bridge`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The first line of [offline.log](offline.log) identifies the source base.
The log includes tool versions, locked input and patched Rust hashes, and raw
test excerpts. The dependency build warned about an unused import in global-constants.

## Evidence

[guard.log](guard.log) selects instructions by ELF virtual address within
seven unwind ranges. Direct calls connect the ranges. Objdump's nearest
symbol labels carry no ownership claim.

* At 0x44d807c a later epoch reaches the owner +0x128 tracker through
  0x3f0e920. Only return value 1 reaches the epoch store at 0x44d80da
  and signature pruning call at 0x44d8105. Both normal paths return 0x1a2.
* The wrapper calls 0x368b9d0. Its initial result word at stack +0x1e0
  is 0x8000000000000001, which the wrapper maps to zero at 0x3f0e966.
  For an open entry (nonzero byte at rbp+0x20), 0x368c0cb calls
  0x36872c0, saves EAX in R15D and calls the voter insertion helper
  0x3cdf6b0. The branch at 0x368c106 tests the saved result. True
  continues the loop without changing the result word. Otherwise
  0x368c114 repeats the check on the same collection and history.
  False at 0x368c11b also continues. Only the crossing clears the open
  byte at 0x368c121 and reaches the result write at 0x368c33c.
* 0x3687396 reads history +0x58 for 0x36c7f70, which calls 0x422e0f0.
  The wide compare at 0x422e243..0x422e261 tests strict two-thirds.
  See [the two-rule check](../../RE-011-node115-bridge-identity-batch-22/README.md)
  for the empty hard-voter assumption.

## Interpretation and test

`Bridge2State::vote_validator_set_finalized` now requires a false-to-true
transition under one active snapshot. The test leaves a vote pending for
epoch 2 while epoch 1 activates. With 400/600 weight a duplicate stays
pending and a second voter decides. With 401/601 a duplicate used to
activate epoch 2. It now leaves the entire state intact, and a distinct
voter joins without activation or pruning. Pending and the count are
offline model labels. The native success word alone cannot distinguish them.

## Reproduce from repository root

Use the #115 index from `make index fde-index`. Run the focused command
with the new test on the base implementation and again with the patch.
The four selected suites passed 18 tests with two signing tests filtered out.

```bash
p=research/work-items/RE-011-i3917-bridge2-state-machine-115/re010-epoch-crossing
export CARGO_TARGET_DIR=work/w6/target
cargo +stable test --locked --offline --manifest-path src/bridge/Cargo.toml --test state_machine validator_epoch_crossing -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/bridge/Cargo.toml --test state_machine --test finalize_set --test vote_decision --test quorum_rules -- --skip signing --test-threads=1
python3 -B "$p/../verify.py"
elf=artifacts/node/115/hl-node
for a in 44d7f10 3f0e920 368b9d0 3cdf6b0 36872c0 36c7f70 422e0f0; do
  end=$(awk -v a=0x$a '$1==a {print $2}' work/index/node-115-fde.tsv)
  echo "0x$a..$end"
  objdump -dw -Mintel --start-address=0x$a --stop-address="$end" "$elf" |
    sed -nE '/^ (44d80(7c|7f|8a|ab|bb|be|c1|c6|ca|da)|44d81(05|25)|3f0e9(3d|52|57|5c|64|66|68)|3f0ead6|368b(9f8|a05|a09|ac1|b20)|368c(03e|048|0b[169d]|0c.|0d0|0f3|0f6|0fe|10.|11.|121|33c|3ea|4fb|52f)|3cdf(7f6|93d|941|a28)|36873(96|9a|9d|a0|b1|b4)|36c82e4|422e2(43|46|4a|4d|52|55|58|5b|5e)):/p'
done
python3 -B - "$p" <<'PY'
import hashlib, pathlib, sys
p = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(p.parent))
import verify
elf = pathlib.Path('artifacts/node/115/hl-node').read_bytes()
sha = hashlib.sha256(elf).hexdigest()
assert sha == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-010 #3917 Linux x86-64 #115', sha)
loads, fdes = verify.parse_pt_load(elf), verify.load_fde_map()
anchors = {}
for line in (p/'guard.log').read_text().splitlines():
    if line.startswith('0x'):
        start, end = (int(s, 16) for s in line.split('..'))
        assert fdes[start] == (end, end-start)
    else:
        addr, raw, _ = line.split('\t', 2)
        va, data = int(addr.strip()[:-1], 16), bytes.fromhex(raw)
        assert start <= va and va+len(data) <= end and va not in anchors
        anchors[va] = data
def mismatches(rows):
    return [va for va, b in rows.items() if verify.read_va(elf, loads, va, len(b)) != b]
assert not mismatches(anchors)
print(len(anchors), 'instruction matches')
for va in (0x368c106, 0x368c11b):
    b = anchors[va]
    assert mismatches({**anchors, va: b[:1]+bytes([b[1]^1])+b[2:]}) == [va]
    print('rejected inverted branch at', hex(va))
PY
```

The byte check rejects each inverted conditional in memory. No masks.
Scope is one admissible vote on a small open tracker with distinct stable
validator identities. The model uses hot addresses in place of resolved
32-byte voter IDs. Native admission limits, selected-entry retention and
cleanup of older epochs remain separate questions. Next trace the tracker
cleanup after 0x368c3cb. No captured execution, compiled identity comparison
or gate request.
