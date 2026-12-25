# RE-011 #3917: the relocation fields of the step that settles expired bridge events

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. The method and its rules are in `RE-001-node115-relocation-engine/README.md`; `rebuild.py` calls that engine.

## Question

`0x2922b10..0x2923c2e` (4,382 bytes) equals #115 outside 44 relocation fields
([compiled body](../RE-011-i3917-bridge-settle-expired/README.md)). Where does each field go, is that destination valid for its type, and
can the window be filled?

## Result

All 44 fields are filled and the window is raw-equal.

- **12 are predicted without reading the field**: `memcmp`, `_Unwind_Resume` and ten GOT slots of jemalloc and `core` functions.
- **32 are read from #115**, under the owner's decision of 2026-12-17. Each is valid for its type.

The engine finds no more support for the 32. The packet of the compiled body has some: for the three floating-point constants the
compiled bytes are equal, and for the four operands that load a panic Location the file, line and column are equal. The other 25 are calls. For them
the compiled symbol has the expected role, each symbol goes to one address and each address has one symbol.

## Limits

- Four callees (`retain`, `remove`, `entry`, `or_default`) are stand-ins in the compiled object, and the queue step
  has stand-in time functions. That the node's callees behave like them is known from their own packets, not from this one.
- Callee bodies are not compared here, and no gate is changed.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-settle-expired-relocations-final
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --self-test
```
