# RE-011 #3922 · Named eth_feeHistory reward omission

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The evm-rpc handler rejected all named objects at its array-only parameter
check. [Replies](requests.log) for synthetic heights 5 and 6 show the base
and patch in order, each preceded by the SHA-256 of handlers.rs. Positional
omission and null already agree. Both named equivalents change from -32602
to the same success without a reward key. An empty vector produces two
empty rows. A second alias after null remains invalid.

## Static evidence

[Original bytes](static.log) use half-open linked ELF VAs with no masks.
The [registration](../../RE-011-node115-fee-history-registration-binding/README.md)
binds the method. The brace branch at 0x2d0c04d reaches 0x1d74d70 and
0x1e52610. The map path initializes stack +0x28 to S+1 at 0x1e52713,
where S is 2^63. Key lengths 17 and 18 index table 0x5cff0c at length
minus ten. The two SIMD comparisons in each arm check the first 16 bytes
and the zero-extended tail of rewardPercentiles or reward_percentiles.
Both reach 0x1e52a69. A slot unequal to S+1 branches to the duplicate
diagnostic at 0x1e530a2. Count and selector use separate presence checks
at 0x1e5297d and 0x1e52853. Unknown keys reach the skip call at 0x1e5296a.

At 0x1e52ae6 the shared option decoder 0x22a64b0 checks the four bytes
of null and returns S. The caller stores that word at +0x28 and rejects
S+1 as a decode error. On successful map completion 0x1e52d54 sets
RAX to S and CMOVNE replaces it only if the slot differs from S+1.
Thus null counts as seen during decoding and omission becomes indistinguishable
from null only at the end. Rust keeps the borrowed JSON null through the
duplicate check and then reuses the positional validation and result path.

Stack +0x80 at 0x1e52d80 becomes result +0x10 via 0x1e52f36. In the
outer poll this travels from +0x80 to +0x38 and R13 at 0x2d0c476,
joining positional arguments at 0x2d0c73a. Positional close at 0x2d0c275
also yields S at 0x2d0c372. The [reward trace](../reward-json-3922/README.md)
follows future +0x10 to +0xa8 and the response bridge. S skips row work
at 0x2a20d19, takes JO at 0x2a21654 and is restored at 0x2a216d6.
Serializer JO at 0x22e0aab skips the field. A present empty vector has
capacity zero and preserves one empty array per successful row.

## Reproduction from the repository root

[Before](before.log) used the new tests alone at
`63fe506bfdc61f7aec11bb1a722fcab2803c52e7` (exit 101, two failures).
[After](after.log) (trailing blank line trimmed) and [related checks](related.log) used the patch on
`8a215b1ce68d48fab5699f76ff098633ff95f672` (three focused tests,
71 crate tests and 33 Python tests passed). All three bases have evm-rpc tree
`fe167e47beba5f8c47ad97bcd05f1825c5c19cf1`. Stable Cargo and rustc
were 1.97.1. Rustfmt checked the new tests successfully. Its handler
check exits 1 on both versions with identical added and removed lines.

```bash
export CARGO_TARGET_DIR=$PWD/work/w6/target
cargo +stable test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler reward_option -- --test-threads=1
uname -sm
cargo +stable -V
rustc +stable -V
python3 -V
sha256sum artifacts/node/115/hl-node src/evm-rpc/{Cargo.lock,src/handlers.rs,tests/fee_history_handler.rs}
cargo +stable test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml
python3 -B -m unittest tests.test_evm_fee_history115
rustfmt +stable --edition 2021 --check src/evm-rpc/tests/fee_history_handler.rs
rustfmt +stable --edition 2021 --check src/evm-rpc/src/handlers.rs
```

For requests.log capture stdout of this offline example on the intermediate base 84df54db84. The fixture file
also defines two unused helpers that generate dead-code warnings.

```bash
set -eu
root=$PWD/work/w6/compare
mkdir -p "$root"
git archive 84df54db84cd29504328f349028dc75f4edbc476 src/evm-rpc | tar -x -C "$root"
for dep in evm global-constants node-runtime $(awk -F'"' '/^name = "node115-/{print $2}' src/evm-rpc/Cargo.lock); do
    ln -sfn "$PWD/src/$dep" "$root/src/$dep"
done
crate=$root/src/evm-rpc
mkdir -p "$crate/examples"
cat src/evm-rpc/tests/fee_history_handler.rs - >"$crate/examples/requests.rs" <<'RS'
fn main() {
    for params in [
        r#"[2,"0x6"]"#,
        r#"[2,"0x6",null]"#,
        r#"{"blockCount":2,"newestBlock":"0x6"}"#,
        r#"{"blockCount":2,"newestBlock":"0x6","rewardPercentiles":null}"#,
        r#"{"blockCount":2,"newestBlock":"0x6","reward_percentiles":[]}"#,
        r#"{"blockCount":2,"newestBlock":"0x6","rewardPercentiles":null,"reward_percentiles":[]}"#,
    ] {
        println!("{} -> {}", params, fee_history(stored(&[5,6]),params));
    }
}
RS
for version in base patch; do
    if [ "$version" = patch ]; then
        cp src/evm-rpc/src/handlers.rs "$crate/src/"
    fi
    sha256sum <"$crate/src/handlers.rs"
    CARGO_TARGET_DIR="$root/$version" cargo +stable run -q --locked --offline --manifest-path "$crate/Cargo.toml" --example requests
done
```

For static.log the parent verifier authenticates the digest and indexed
unwind ranges. Six bit flips in memory test the selected instruction checks.

```bash
python3 -B - <<'PY'
import capstone, hashlib, runpy
v = runpy.run_path("research/work-items/RE-011-node115-fee-history-request-admission/verify.py")
data = v["data"]
print("RE-011 #3922 Linux x86-64 #115", hashlib.sha256(data).hexdigest(), "Capstone", capstone.__version__)
def read(a, n):
    return v["read_va"](data, a, n)
for span in """
2d0c04d-2d0c0a4 1d74d70-1d74dd6 1e52696-1e526a8
1e526d1-1e52748 1e52790-1e5285f 1e528ac-1e528f9
1e52950-1e52989 1e529e9-1e52a1a 1e52a31-1e52a7e 1e52ade-1e52b1f
1e530a2-1e53108 1e52c5a-1e52c70 1e52d54-1e52dbd
1e52ef1-1e52f44 22a651c-22a65cd 2d0c445-2d0c48f
2d0c275-2d0c295 2d0c363-2d0c37b 2d0c325-2d0c346 1d6b8e2-1d6b910
2d0c73a-2d0c78a 2d0c7b1-2d0c7e7 2a1fda1-2a1fdb3 2a1fe4e-2a1fe68
2a20d0f-2a20d26 2a215f1-2a21664 2a2167e-2a21683 2a216b7-2a216e5 22e0aa6-22e0ac5
""".split():
    a, b = (int(x,16) for x in span.split("-"))
    assert any(lo <= a < b <= hi for lo,hi in v["extents"])
    raw = read(a,b-a)
    assert sum(i.size for i in v["md"].disasm(raw,a)) == len(raw), span
    print(span,raw.hex())
for a,b in [(0x2d0c08f,0x1d74d70),(0x1d74dbd,0x1e52610),(0x1e52ae6,0x22a64b0)]:
    assert v["relative"](a,"e8") == b
    print(hex(a),"calls",hex(b))
assert v["relocs"][0x64455a8] == 0x2a1fd20
table = v["relative"](0x1e527a3,"488d15")
print(hex(table),[hex(v["arm"](table,i)) for i in range(9)])
for name,arm,first,last in [(b"rewardPercentiles",0x1e528ac,0x1e528b0,0x1e528c0),
                            (b"reward_percentiles",0x1e528ca,0x1e528ce,0x1e528de)]:
    assert v["arm"](table,len(name)-10) == arm
    a = v["relative"](first,"660f7405")
    b = v["relative"](last,"660f740d")
    assert read(a,16) == name[:16] and read(b,16) == name[16:].ljust(16,b"\0")
    print(hex(arm),hex(a),hex(b),name)
for a,offset,expected in [
    (0x1e52a78,1,"jne 0x1e530a2"),
    (0x1e52d6a,2,"cmovne rax, rcx"),
    (0x22a652c,2,"movabs r14, 0x8000000000000000"),
    (0x2d0c476,4,"mov r13, qword ptr [rsp + 0x38]"),
    (0x2d0c372,3,"lea r13, [rax - 1]"),
    (0x22e0aab,0,"jo 0x22e0ace")]:
    raw = bytearray(read(a,15))
    for changed in (False,True):
        if changed:
            raw[offset] ^= 1
        i = next(v["md"].disasm(bytes(raw),a))
        actual = i.mnemonic+" "+i.op_str
        print(hex(a),i.bytes.hex(),actual,"PASS" if actual == expected else "REJECT")
        assert (actual == expected) != changed
PY
```

Only reconstructed Rust ran. The fixtures exercise the in-memory server.
The separate hl-node historical backend, precise malformed-input diagnostic
data, live storage and native equivalence remain open. Next trace diagnostic
construction for duplicate named keys through the outer error response.
