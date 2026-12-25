#!/usr/bin/env python3
"""Change one rule of the raw 4 reconstruction at a time; the oracle replay must fail each time.

Uses the temporary crate of RE-007-i3920-set-funding-values/mutate.py around the
replay src/hl-node/tests/insert_margin_table_115.rs. The rules are in
dex-registry (name, permission), clearinghouse (table checks, insert) and
src/hl-node/src/perp_deploy/margin_tables.rs (order, word).
Run from the repository root:  python3 -B research/work-items/RE-007-i3920-insert-margin-table/mutate.py
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('funding_mutate', HERE.parent / 'RE-007-i3920-set-funding-values' / 'mutate.py')
funding = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(funding)

CH = 'clearinghouse/src/margin_table_registration.rs'
NODE = 'replay/src/perp_deploy/margin_tables.rs'
AUTH = """        self.authorize_hip3_action(pdi, Hip3DeployAction::InsertMarginTable, caller)
            .map_err(I::Registry)?;
"""
MUTANTS = [
    ('name bound 99', 'if dex.len() > 100 {', 'if dex.len() > 99 {'),
    ('name bound 101', 'if dex.len() > 100 {', 'if dex.len() > 101 {'),
    ('no authorization', AUTH, ''),
    ('permission of setMarginTableIds', AUTH, AUTH.replace('InsertMarginTable', 'SetMarginTableIds')),
    ('description bound 249', 'MAX_DESCRIPTION_LEN: usize = 250', 'MAX_DESCRIPTION_LEN: usize = 249', CH),
    ('four tiers', 'MAX_TIERS: usize = 3', 'MAX_TIERS: usize = 4', CH),
    ('leverage 51', 'MAX_TIER_LEVERAGE: u8 = 50', 'MAX_TIER_LEVERAGE: u8 = 51', CH),
    ('bound one lower', 'MAX_LOWER_BOUND: u64 = 1_000_000_000_000_000', 'MAX_LOWER_BOUND: u64 = 999_999_999_999_999', CH),
    ('input limit one higher', '= 0x0CCC_CCCC_CCCC_CCCC', '= 0x0CCC_CCCC_CCCC_CCCD', CH),
    ('99 tables at most', 'MAX_CUSTOM_TABLES: usize = 100', 'MAX_CUSTOM_TABLES: usize = 99', CH),
    ('ID 50 allowed', 'if id <= SEED_TABLE_ID {', 'if id < SEED_TABLE_ID {', CH),
    ('ID counts from the length', '        .wrapping_add(1);', '        .min(49 + len as u32).wrapping_add(1);', CH),
    ('tree one table later', 'FLAT_TO_TREE_LEN: usize = 64', 'FLAT_TO_TREE_LEN: usize = 65', CH),
    ('table not stored', '    *tables = wrap(store.custom);\n', '    *tables = wrap(seed_custom_tables(word));\n', NODE),
    ('no word', 'validate_margin_table(raw, word)?', 'validate_margin_table(raw, 0)?', NODE),
]


if __name__ == '__main__':
    sys.exit(funding.run_mutants(HERE.name, 'insert_margin_table_115.rs', 'margin_table_ids.rs', MUTANTS,
                                 module='perp_deploy/margin_tables.rs'))
