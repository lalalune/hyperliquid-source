# RE-001 · When does each timestamp operation set the batch flag?

Foundation utilities #3906, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This supplements the [original five-operation analysis](../README.md)
without changing its files. The [offline log](offline.log) starts with
the four instructions checked in each middle routine, using ELF virtual
addresses. The original checker validates the complete middle excerpts,
gate, resolver, FDEs, caller census and vtable against this artifact.

## Observed branches

Each middle calls 0x5fb6910 and checks the low status byte. On success
it stores one at batch +0x22 before calling the method at vtable +0x18.
The five store/call pairs are 0x5fbf820/0x5fbf828, 0x5fc0537/0x5fc053f,
0x5fc1227/0x5fc122f, 0x5fc20d3/0x5fc20db and 0x5fc4270/0x5fc4278.
The [put excerpt](../mid_put.txt) also shows that the loads for key and
timestamp assembly follow the call. The resolver error path skips them.

The [gate](../gate_main.txt) at 0x5e882f5 and [resolver](../resolver.txt)
at 0x5fb693e load qword timestamp sizes and test zero before comparing
the caller length. The gate reads the low flag byte after the length
check. The virtual validator result is tested at 0x5e88d43 with
`test %eax,%eax` and `jns`. Bit 31 selects the error branch. This last
path is established by the gate body alone. All five recorded wrapper
calls pass a zero flag.

## Offline replay

Run from the repository root on Linux x86-64 with Python 3.14.10, pytest,
objdump and readelf. The original checker uses work/hl-node-115.bin as
a local alias for artifacts/node/115/hl-node. No captured code runs.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-ts-gate-ops-115
test -e work/hl-node-115.bin || ln -s ../artifacts/node/115/hl-node work/hl-node-115.bin
python3 -B "$p/verify.py"
t=tests/test_ts_gate_ops_115.py
tmp=$(mktemp -d "$PWD/work/ts-batch.XXXXXXXX")
mkdir "$tmp"/{tools,tests}
cp "$t" "$tmp/tests/"
for commit in e0d5b5cdac5361d1daf963b8c149658d0077fc66 b82232f829410c7626b0fa26216fbd99ca247492; do
    git show "$commit:tools/ts_gate_ops_115.py" > "$tmp/tools/ts_gate_ops_115.py"
    python3 -B -m pytest -q --tb=short "$tmp/$t"
done
python3 -B -m pytest -q --tb=short "$t"
python3 -B "$t"
```

The two controls fail four tests each. The base fails the malformed
operation check. PR #8778 fixes that input but moves the flag store
past the callback. Both miss the zero-size read guard, signed dword
result and qword wrap. The combined model passes all 15 tests and
121 direct checks. Exact Python input types and restoring a flag on
a rejected synthetic ID are model policies. No native rollback is
inferred. No registry or progress gate changes. The concrete virtual
write target and protection hash paths remain unresolved.
