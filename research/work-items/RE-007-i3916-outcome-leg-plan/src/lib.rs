//! Outcome leg plan builder, node 115 function 0x3c02d40 (risk 3916).

/// A 24-byte leg: outcome id, token index, units.
pub struct Leg {
    pub outcome: u64,
    pub token: u64,
    pub units: u64,
}

/// The by-value argument (48 bytes, passed by pointer).
pub struct Input {
    pub legs: Vec<(u64, u64)>,
    pub outcome: u64,
    pub units: u64,
    pub token: u64,
}

/// Stand-in for the 0xa8-byte value at offset 0 of the plan. The node writes
/// only its word 2 here; the other variants model its size and the niche
/// (word 3) that the outer Option uses.
#[repr(u64)]
pub enum Kind {
    A([u64; 20]) = 0,
    B([u64; 20]) = 1,
    C = 2,
}

pub struct Plan {
    pub kind: Kind,
    pub single: Vec<Leg>,
    pub per_item: Vec<Leg>,
    pub mode: u8,
}

pub struct State;

impl State {
    /// 0x3c02d40. None when units is 0; otherwise one leg per input pair
    /// (pushed one by one) and a one-element vector with (outcome, token, units).
    pub fn outcome_leg_plan(&self, input: Input) -> Option<Plan> {
        let Input { legs, outcome, units, token } = input;
        if units == 0 {
            return None;
        }
        let mut per_item = Vec::new();
        for (o, t) in legs {
            per_item.push(Leg { outcome: o, token: t, units });
        }
        Some(Plan {
            kind: Kind::C,
            single: vec![Leg { outcome, token, units }],
            per_item,
            mode: 2,
        })
    }
}
