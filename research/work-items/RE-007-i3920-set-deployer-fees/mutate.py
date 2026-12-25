#!/usr/bin/env python3
"""Change one rule of DexRegistry::set_deployer_fees at a time; the oracle replay must fail each time.

Uses the temporary crate of RE-007-i3920-set-funding-values/mutate.py around the
replay src/hl-node/tests/set_deployer_fees_115.rs.
Run from the repository root:  python3 -B research/work-items/RE-007-i3920-set-deployer-fees/mutate.py
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('funding_mutate', HERE.parent / 'RE-007-i3920-set-funding-values' / 'mutate.py')
funding = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(funding)

AUTH = """        self.authorize_hip3_action(pdi, Hip3DeployAction::SetDeployerFees, caller)
            .map_err(E::Registry)?;
"""
STAR = """            if star {
                return Err(E::StarDex);
            }
"""
ANY = """            if change.growth_mode && any_blocked {
                return Err(E::GrowthModeBlocked);
            }
"""
KEEP = "                gm = GrowthMode::Blocked;\n"
UNSET = """    if *state == UNSET {
        states.swap_remove(at);
    }
"""
SOON = "if (old.fs, old.gm) != (fs, gm) {"
MUTANTS = [
    ('scale text bound 99', 'FEE_SCALE_MAX_LEN: usize = 100', 'FEE_SCALE_MAX_LEN: usize = 99'),
    ('scale text bound 101', 'FEE_SCALE_MAX_LEN: usize = 100', 'FEE_SCALE_MAX_LEN: usize = 101'),
    ('scale 3 refused', '(0.0..=FEE_SCALE_MAX)', '(0.0..FEE_SCALE_MAX)'),
    ('growth scale 10 allowed', '(0.0..GROWTH_FEE_SCALE_END)', '(0.0..=GROWTH_FEE_SCALE_END)'),
    ('one bound for both modes', 'GrowthMode::Enabled => (0.0..GROWTH_FEE_SCALE_END)', 'GrowthMode::Enabled => (0.0..FEE_SCALE_MAX)'),
    ('30 days on every chain', '        60\n', '        2_592_000\n'),
    ('60 seconds on every chain', '        2_592_000\n', '        60\n'),
    ('no authorization', AUTH, ''),
    ('permission of another action', AUTH, AUTH.replace('SetDeployerFees', 'SetMarginModes')),
    ('Star not refused', STAR, ''),
    ('block taken away', KEEP, ''),
    ('blocked sibling ignored', ANY, ''),
    ('own block ignored', """                if change.growth_mode {
                    return Err(E::GrowthModeBlocked);
                }
""", ''),
    ('no interval', SOON, 'if false {'),
    ('interval for an equal state', SOON, 'if true {'),
    ('interval only for the scale', SOON, 'if old.fs != fs {'),
    ('equal state takes the new time', 'if (state.fs, state.gm) != (new.fs, new.gm) {', 'if true {'),
    ('default state kept', UNSET, ''),
    ('blocked sibling before the interval', "            let old = states.iter().find", ANY + "            let old = states.iter().find"),
    ('place without the DEX', 'pdi.0 * 10_000 + index', 'index'),
]


if __name__ == '__main__':
    sys.exit(funding.run_mutants(HERE.name, 'set_deployer_fees_115.rs', 'deployer_fees.rs', MUTANTS))
