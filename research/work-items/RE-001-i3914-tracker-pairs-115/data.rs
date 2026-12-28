// Deterministic encoding inputs. No key material or signing operation.
#[allow(dead_code)]
#[path = "pair.rs"]
mod pair;

use node115_alt_trading_action_serialize::types::{Hash, L1Map, Signature, H160, U256};
use pair::{Proposal, QuorumStatus, UniqueKeyState, ValueState};
use std::collections::VecDeque;

fn signature(i: usize) -> Signature {
    let limits = [0, 1, 15, 16, 255, 256, u64::MAX];
    let high = limits[i % limits.len()];
    Signature {
        r: U256([high, 0, 0, 0]),
        s: U256([i as u64, 1, 2, high]),
        v: [0, 27, 127, 128, 255][i % 5],
    }
}

fn main() {
    for seed in 0..20 {
        let mut rows = VecDeque::new();
        for j in 0..seed % 4 {
            let mut vks = VecDeque::new();
            let mut hvs = VecDeque::new();
            for k in 0..(seed + j) % 4 {
                vks.push_back((Hash([10 + k as u8; 32]), signature(seed + j + k)));
            }
            for k in 0..(seed + j + 2) % 4 {
                hvs.push_back((H160([20 + k as u8; 20]), signature(seed + j + k + 1)));
            }
            rows.push_back((
                Proposal(Hash([j as u8; 32])),
                ValueState {
                    vks: L1Map::Ring(vks),
                    hvs: L1Map::Ring(hvs),
                },
            ));
        }
        for decided in [false, true] {
            let qst = if decided {
                QuorumStatus::Q(Proposal(Hash(std::array::from_fn(|i| i as u8))))
            } else {
                QuorumStatus::N
            };
            let state = UniqueKeyState {
                qst,
                vts: L1Map::Ring(rows),
            };
            for bytes in [
                rmp_serde::to_vec(&state).unwrap(),
                rmp_serde::to_vec_named(&state).unwrap(),
            ] {
                for byte in bytes {
                    print!("{byte:02x}");
                }
                println!();
            }
            let L1Map::Ring(saved) = state.vts else {
                unreachable!()
            };
            rows = saved;
        }
    }
}
