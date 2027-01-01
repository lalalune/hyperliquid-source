"""Rebuild the harness of this packet and compare with node #115, with the checker of RE-001-node115-unit-sweep.

Usage: check.py --out DIR [--write] [--register]
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("unit_sweep_check", HERE.parent / "RE-001-node115-unit-sweep/check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
check.HERE, check.REL = HERE, HERE.relative_to(check.ROOT).as_posix()

EXPECTED_README_MD_EXACT = ['# RE-001 #3929: server crate and standard library bodies, six functions', '', 'Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF', 'virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.', '', '## Result', '', 'Six functions, 7,757 bytes, equal to a compiled body outside their relocation fields:', '', '| FDE | Bytes | Function | Harness and units |', '| --- | --- | --- | --- |', '| 0x14eb1d0 | 2,768 | `h2::proto::streams::DynStreams::recv_headers` | web, 2 |', '| 0x17019e0 | 2,501 | `jsonrpsee_core::server::MethodResponse::response::<T>` | rpc, 6 |', '| 0x1705180 | 529 | `<jsonrpsee_types::ErrorCode as Serialize>::serialize` | rpc, 4 |', '| 0x17024e0 | 416 | `jsonrpsee_types::ErrorObject::owned` | RE-001-node115-method-response, 16 |', '| 0x51d6cd0 | 556 | `BTreeMap::remove`, 32-byte key, 376-byte value | RE-001-node115-btree-bulk-push-layouts/map-choice, 5 |', '| 0x235c5b0 | 987 | `Vec::from_iter` over a ring iterator, 408-byte items | the same, 4 |', '', "The first four are the crates' own source. The last two are standard library source over stand-in types, so they", 'establish item sizes and the key comparison, not names.', '', '## Crate versions', '', '- h2 is 0.3.26. The body is the same with 0.3.27, but then only two of the six panic locations agree; with 0.3.26 all', '  six do.', '- indexmap 2.7.1 on hashbrown 0.15.2 (default features with serde and raw-entry), and jsonrpsee 0.26.1 agree in every panic', '  location these functions have.', '', 'The routes, request types and results in the harnesses only make the crates generate these functions; they are not a', "reconstruction of the node's servers. Unit counts are fitted build parameters, and the sort and map functions in the", 'rpc harness only change which small codegen units rustc merges.', '', '## Reproduce', '', '```', 'cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-server-crate-bodies/harness/web/Cargo.toml', 'python3 -B research/work-items/RE-001-node115-server-crate-bodies/check.py --out work/server-crates', 'python3 -B -m unittest tests.test_residual_unit_sweep_115', '```', '', 'The checker, its controls and its limits are those of [RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/);', '[offline.log](offline.log) is a second build in a new directory. Callee fields are bound from #115 and checked for', 'one-to-one consistency; link placement is not predicted.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    check.main()
