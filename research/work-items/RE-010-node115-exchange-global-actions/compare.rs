//! Read scenarios only. Emit the live fields after each transition.
#![forbid(unsafe_code)]
use exchange::{
    action_wire::user::nested::global::GlobalVote as V, assets::SpotTokenMeta, clock::ExchangeTime,
    global_actions::GlobalActionError, global_vote::listed_addresses, orchestrator::Exchange,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use std::io::{self, BufRead};

const NAMES: [&[u8]; 9] = [
    b"", b"hYPE", b"HyPE", b"HYpE", b"HYPe", b"HYP", b"HYPE2", b"HYPE", b"HYPE",
];

fn main() {
    let mut ex = Exchange::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut number = || fields.next().unwrap().parse::<u64>().unwrap();
        let reset = number() != 0;
        let chain = number() as u8;
        let mode = number();
        let date = [number() as u32, number() as u32, number() as u32];
        let tag = number();
        let v = number();
        let aux = number();
        let a = fields.next().unwrap();
        let addr = std::array::from_fn(|i| u8::from_str_radix(&a[2 * i..2 * i + 2], 16).unwrap());
        assert!(fields.next().is_none());
        if reset {
            ex = Exchange::new();
            ex.spot_meta.tokens = vec![
                SpotTokenMeta {
                    sz_decimals: 0,
                    wei_decimals: 0
                };
                NAMES.len()
            ];
        }
        ex.begin_block(1, ExchangeTime::from_words(date).unwrap().unix_millis());
        let flag = v != 0;
        let vote = match tag {
            21 => V::b(v),
            33 => V::o(v),
            43 => V::y(flag),
            45 => V::A((addr, flag)),
            47 => V::C((addr, flag)),
            48 => V::D((addr, flag)),
            49 => V::E(flag),
            61 => V::Q(flag.then_some(aux)),
            65 => V::W(v),
            66 => V::X(v),
            67 => V::Y(flag),
            68 => V::Z((addr, flag)),
            70 => V::bb(v),
            71 => V::cc(v),
            73 => V::ee(flag),
            77 => V::ii(flag),
            79 => V::kk(v),
            80 => V::mm(v),
            93 => V::zz(flag),
            94 => V::AA(flag),
            96 => V::CC(flag),
            103 => V::KK(flag),
            108 => V::RR(v),
            111 => V::VV(flag),
            123 => V::jjj(flag),
            127 => V::nnn(flag.then_some(aux)),
            128 => V::ooo(v),
            131 => V::rrr(flag),
            132 => V::sss(flag),
            _ => panic!("unknown tag"),
        };
        assert_eq!(vote.selector().index() as u64 + 20, tag);
        let mut read = false;
        let name = |i: usize| {
            read = true;
            NAMES[i]
        };
        let outcome = if mode == 0 {
            ex.apply_global(chain, &vote, name).map(|_| true)
        } else {
            let listed = listed_addresses(chain)[0];
            let signer = if mode == 1 { listed } else { [1; 20] };
            let caller = match mode {
                1 | 2 => signer,
                3 => listed,
                4 => [0; 20],
                _ => unreachable!(),
            };
            let mut snapshots = SnapshotStore::new(11);
            snapshots.insert_snapshot(EpochSnapshot {
                epoch: 11,
                entries: vec![ValidatorEntry {
                    key: [1; 32],
                    signer,
                    stake: 1,
                    hot_address: [0; 20],
                }],
            });
            ex.vote_global_action(chain, &snapshots, caller, &vote, name)
        };
        let (status, detail, success) = match outcome {
            Ok(ok) => (0x1a2i32, 0, ok),
            Err(GlobalActionError::Rejected { status, detail }) => {
                (status.into(), detail.unwrap_or(0), false)
            }
            Err(GlobalActionError::DivisionByZero) => (-1, 0, false),
            Err(error) => (error.status().unwrap().into(), 0, false),
        };
        print!(
            "{status} {detail} {} {} {}",
            success as u8,
            read as u8,
            (!ex.global_votes.is_empty()) as u8
        );
        let s = &ex.global_settings;
        for b in [
            s.spot_disabled,
            s.upper_e,
            s.evm_enabled,
            s.ii,
            s.zz,
            s.hip3_no_cross,
            s.dex_abstraction_enabled,
            ex.outcome.flagged,
            s.upper_vv,
            s.tde,
            s.rrr,
            ex.end_state.wrap_sends,
            s.upper_y,
        ] {
            print!(" {}", b as u8);
        }
        for value in [s.b, s.o, s.kk, s.mm, s.pmn, s.aci, s.upper_x] {
            print!(" {value}");
        }
        for opt in [s.nnn, s.upper_q, ex.end_state.special_token] {
            print!(" {} {}", opt.is_some() as u8, opt.unwrap_or(0));
        }
        let bb =
            s.bb.map_or((0, 0), |p| (p.interval_ms.get(), p.periods_per_year));
        let cc =
            s.cc.map_or((0, 0), |p| (p.interval_ms.get(), p.last_bucket));
        print!(" {} {} {} {}", bb.0, bb.1, cc.0, cc.1);
        for set in [
            &ex.outcome.affected,
            &s.allowed_liquidators,
            &s.upper_d,
            &s.disabled_validators,
        ] {
            print!(" {}", set.len());
            for user in set {
                print!(" ");
                for byte in user {
                    print!("{byte:02x}");
                }
            }
        }
        println!();
    }
}
