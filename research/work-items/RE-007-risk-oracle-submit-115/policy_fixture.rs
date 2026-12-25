// SPDX-License-Identifier: MIT
// Included in a temporary copy of the policy module for private-field access.
pub(crate) fn scenario(mode: u8, tree: bool) -> Policies {
    let default = Config {
        mode: [Mode::Enable, Mode::Auto, Mode::Disable][mode as usize],
        n: 7,
        tolerance: 0.25,
        enabled: mode != 2,
        other: false,
    };
    let exception = Change {
        mode: Some(Mode::Disable),
        n: Some(23),
        tolerance: Some(-0.0),
        enabled: Some(false),
        other: None,
    };
    let rows = [(Key::Perp(0, books::OracleKind::Spot), exception)];
    Policies {
        default,
        changes: if tree {
            Map::Tree(rows.into())
        } else {
            Map::Small(rows.into())
        },
    }
}
pub(crate) fn inspect(answer: &Config) -> (usize, u8) {
    (answer.n, answer.mode as u8)
}
