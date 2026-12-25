# RE-011 #3917: relocation fields of twelve bridge writers from unedited libraries

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. The method and its rules are in
`RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine for the rows of [rows.txt](rows.txt).

All 12 windows (7,288 bytes) are raw-equal with their 149 fields filled. No field was predicted: all were read from #115 under the owner's decision of
2026-12-17. For 7 the engine finds further support, for 142 nothing but the type of the operand.
[The packet of the bodies](../RE-011-i3917-bridge-plain-writers/README.md) compares the texts and the names of the called functions. No owner and no gate is changed.

```sh
P=research/work-items/RE-011-i3917-bridge-plain-writers-relocations-final
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --self-test
```
