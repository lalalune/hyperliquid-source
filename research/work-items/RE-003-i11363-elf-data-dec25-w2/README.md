# RE-003 #11363 · Exception tables of registered functions, from offline rebuilds (Dec 25, wave 2)

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which open `.gcc_except_table` bytes of functions whose `.text` is registered does an offline build without
  registry dependencies give?
- **Toolchain**: rustc/cargo 1.95.0, `--target x86_64-unknown-linux-gnu`, with the settings of each packet's own build
- **Static only**: the node is parsed. Harness crates are compiled; the node is never run.
- **Claim status**: observation. Part of #11363 and #11364. No `.text` credit and no acceptance gate is requested.

## Result

**131 tables, 20,340 bytes** in 124 windows, from the builds of 24 packets ([builds.tsv](builds.tsv)).
No table has a type entry, so all bytes are as compiled. 51 of the tables have contents
that occur once in the section. For the others the comparison shows equal contents, but not that no other table would fit.

## Method

1. `replay.py` runs the build of a packet in a throwaway overlay of the checkout: the commands of its README, its crates and its
   top-level `.rs` files. There is no network, `CARGO_HOME` is empty and the node is not executable. A crate whose lock file names
   the registry is patched to the copies of the same versions vendored in this repository (`cargo_shim.py`); if one is missing,
   or the new lock file would name another version, the build is refused. No committed lock file is changed.
2. `harvest.py` takes a compiled function for a node function if the size is the same, the code is equal outside relocation
   fields and only the relaxations of the psABI are needed.
3. `register.py` fills the type entries and compares the table with the node, byte for byte. The compiled FDE must equal the node
   too. Only its closing `DW_CFA_nop` padding may differ, because LLVM pads the last FDE of an object to eight bytes. FDE bytes
   are not registered here.
4. Each packet was built twice in separate new directories. A record counts only if both builds give the same table, CIE and
   call-frame program. 29 records of the first builds were not given again (time limit) and are left out.

The address of a table is the one that the node's FDE names, so the placement repeats the node; the contents do not.

## Limits

- 65 of 1,405 packets that own such functions were tried, in order of open bytes; 29 gave no object. The usual reason is
  a crate that is not vendored here (`hyper`, `tokio` 1.53.1, `jsonrpsee-core`).
- A function that several packets can build is listed with the first of them.

## Reproduce

```sh
p=research/work-items/RE-003-i11363-elf-data-dec25-w2
cut -f2 $p/builds.tsv | tail -n +2 | sort -u > work/list
python3 -B $p/replay.py work/list work/first --lanes 6 --limit 700
python3 -B $p/replay.py work/list work/second --lanes 6 --limit 700
python3 -B $p/register.py work/first work/second
python3 -B $p/register.py --check
python3 -B $p/register.py --self-test
```
