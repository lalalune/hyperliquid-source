//! Root-input projection for Exchange slot 32 (`vtg`, `#115` `0x57c0c70`).
//!
//! Converts every one of the 114 recovered `GlobalAction` variants (`0..=113`)
//! into [`VtgP`] and reduces via [`reduce_vtg_tracker`].

use std::collections::BTreeMap;

use super::{
    named_checkpoint_typed::vote_trackers::{
        Quorum, Vtg,
        actions::{
            AuctionChange, AuctionName, AuctionParams, BackstopMode, Bole, Contract, CrossMargin,
            GlobalAction, MarginMode, Mode, NodeIp, Operation, OracleChange, OracleMode, Priority,
            PriorityAuction, ReferencePrice, Routing, TrackerName, ValidatorAction,
            ValidatorOperation, VaultSide,
        },
    },
    state_file_inputs_votes::outcome_to_vote_key,
};
use crate::abci_hash::{
    ReductionNode as Node,
    vtg_tracker::{
        PField, VoteProjection, VtgEntryValue, VtgP, VtgRecord, VtgTrackerRootInput,
        reduce_vtg_tracker,
    },
};

fn p_u8(b: u8) -> PField {
    PField::Value(vec![b])
}

fn p_bool(b: bool) -> PField {
    p_u8(u8::from(b))
}

fn p_u32(v: u32) -> PField {
    PField::Value(v.to_le_bytes().to_vec())
}

fn p_u64(v: u64) -> PField {
    PField::Value(v.to_le_bytes().to_vec())
}

fn p_str(s: &str) -> PField {
    PField::Value(s.as_bytes().to_vec())
}

fn p_addr(a: [u8; 20]) -> PField {
    PField::Value(a.to_vec())
}

fn p_ip(ip: &NodeIp) -> Vec<u8> {
    match ip {
        NodeIp::Ip(v) => v.0.map(|b| b.0).to_vec(),
    }
}

fn p_opt_str(s: &Option<String>) -> PField {
    PField::Optional(s.as_ref().map(|x| x.as_bytes().to_vec()))
}

fn p_opt_u64(v: Option<u64>) -> PField {
    PField::Optional(v.map(|x| x.to_le_bytes().to_vec()))
}

fn p_opt_bool(v: Option<bool>) -> PField {
    PField::Optional(v.map(|b| vec![u8::from(b)]))
}

fn p_opt_pos_u64(v: Option<u64>) -> PField {
    PField::Optional(v.map(|x| x.to_le_bytes().to_vec()))
}

fn p_map_str_bool(m: &BTreeMap<String, bool>) -> PField {
    PField::Map(m.iter().map(|(k, &v)| (p_str(k), p_bool(v))).collect())
}

fn p_map_str_str(m: &BTreeMap<String, String>) -> PField {
    PField::Map(m.iter().map(|(k, v)| (p_str(k), p_str(v))).collect())
}

fn p_map_str_opt_str(m: &BTreeMap<String, Option<String>>) -> PField {
    PField::Map(m.iter().map(|(k, v)| (p_str(k), p_opt_str(v))).collect())
}

fn p_map_u64_bool(m: &BTreeMap<u64, bool>) -> PField {
    PField::Map(m.iter().map(|(&k, &v)| (p_u64(k), p_bool(v))).collect())
}

fn encode_auction_params(p: &AuctionParams, buf: &mut [u8; 40]) {
    if let Some(s) = p.s {
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[8..16].copy_from_slice(&s.to_le_bytes());
    }
    if let Some(d) = p.d {
        buf[16..24].copy_from_slice(&d.0.get().to_le_bytes());
    }
    if let Some(i) = p.i {
        buf[24..32].copy_from_slice(&i.0.get().to_le_bytes());
    }
    buf[32..40].copy_from_slice(&p.m.to_le_bytes());
}

fn encode_optional_record(c: &AuctionChange) -> PField {
    let mut buf = [0u8; 40];
    match c {
        AuctionChange::Disabled => buf[0..4].copy_from_slice(&2u32.to_le_bytes()),
        AuctionChange::Enabled(p) => encode_auction_params(p, &mut buf),
    }
    PField::Value(buf.to_vec())
}

fn encode_record_choice(p: &Priority) -> PField {
    let mut buf = [0u8; 48];
    match p {
        Priority::G(PriorityAuction::Disabled) => buf[0..4].copy_from_slice(&2u32.to_le_bytes()),
        Priority::G(PriorityAuction::Enabled(r)) => {
            let mut rec = [0u8; 40];
            encode_auction_params(&r.p, &mut rec);
            buf[0..40].copy_from_slice(&rec);
            buf[40..48].copy_from_slice(&r.n.0.get().to_le_bytes());
        }
        Priority::P(g) => {
            buf[0..4].copy_from_slice(&3u32.to_le_bytes());
            buf[8..16].copy_from_slice(&g.g.to_le_bytes());
        }
    }
    PField::Value(buf.to_vec())
}

fn encode_oracle_change(c: &OracleChange) -> PField {
    let mode = c.m.as_ref().map(|m| {
        vec![match m {
            OracleMode::E => 0,
            OracleMode::A => 1,
            OracleMode::D => 2,
        }]
    });
    PField::Group(vec![
        PField::Optional(mode),
        p_opt_u64(c.n),
        p_opt_str(&c.r),
        p_opt_bool(c.k),
        p_opt_bool(c.c),
    ])
}

fn encode_word_choice(m: &Mode) -> PField {
    let mut buf = [0u8; 16];
    let (tag, payload) = match *m {
        Mode::E => (0u64, 0u64),
        Mode::N => (1, 0),
        Mode::T => (2, 0),
        Mode::M(v) => (3, v),
    };
    buf[0..8].copy_from_slice(&tag.to_le_bytes());
    buf[8..16].copy_from_slice(&payload.to_le_bytes());
    PField::Value(buf.to_vec())
}

fn validator_action_to_pfield(a: &ValidatorAction) -> Option<PField> {
    Some(match a {
        ValidatorAction::D(s) => PField::Alternative(0, vec![p_str(s)]),
        ValidatorAction::QuarantineUser((u, b)) => {
            PField::Alternative(1, vec![p_addr(u.0), p_bool(*b)])
        }
        ValidatorAction::CanonicalTokenDeployer((s, u)) => {
            PField::Alternative(2, vec![p_str(s), p_addr(u.0)])
        }
        ValidatorAction::DisablePerpDex((s, b)) => {
            PField::Alternative(3, vec![p_str(s), p_bool(*b)])
        }
        ValidatorAction::AllowHip3GrowthMode((s, b)) => {
            PField::Alternative(4, vec![p_str(s), p_bool(*b)])
        }
        ValidatorAction::Outcome(o) => {
            let vk = outcome_to_vote_key(o);
            PField::Alternative(5, vec![PField::Vote(VoteProjection::new(&vk)?)])
        }
        ValidatorAction::ModifyAqav2(m) => PField::Alternative(
            6,
            vec![
                p_u64(m.token),
                p_addr(m.technical_staker.0),
                p_addr(m.treasury_staker.0),
                p_addr(m.treasury_evm_address.0),
                p_addr(m.evm_rebalance_contract.0),
            ],
        ),
    })
}

fn encode_bole(b: &Bole) -> PField {
    match b {
        Bole::E(v) => PField::Alternative(0, vec![p_bool(*v)]),
        Bole::Reserve(r) => {
            let curve = match &r.y {
                None => PField::Alternative(0, vec![]),
                Some(rc) => PField::Alternative(
                    1,
                    vec![PField::Group(vec![
                        p_str(&rc.min_rate),
                        p_str(&rc.max_rate),
                        p_str(&rc.kink_rate),
                        p_str(&rc.kink_utilization),
                    ])],
                ),
            };
            PField::Alternative(
                1,
                vec![
                    p_u64(r.t),
                    p_opt_str(&r.l),
                    curve,
                    p_opt_u64(r.b),
                    p_opt_u64(r.s),
                    p_opt_u64(r.ub),
                    p_opt_u64(r.us),
                    p_opt_str(&r.upper_mp),
                    p_opt_str(&r.mp),
                ],
            )
        }
        Bole::B(s) => PField::Alternative(2, vec![p_opt_str(s)]),
        Bole::Backstop(bt) => PField::Alternative(
            3,
            vec![p_u64(bt.t), p_opt_str(&bt.p), p_opt_str(&bt.upper_p), p_opt_u64(bt.c)],
        ),
        Bole::P(v) => PField::Alternative(4, vec![p_bool(*v)]),
        Bole::Ps(v) => PField::Alternative(5, vec![p_bool(*v)]),
        Bole::Mu(v) => PField::Alternative(6, vec![p_bool(*v)]),
        Bole::F(s) => PField::Alternative(7, vec![p_str(s)]),
        Bole::Testnet(bu) => {
            let op = match bu.a.operation {
                Operation::Borrow => 0,
                Operation::Supply => 1,
                Operation::Repay => 2,
                Operation::Withdraw => 3,
            };
            PField::Alternative(
                8,
                vec![
                    p_addr(bu.u.0),
                    PField::Group(vec![p_u8(op), p_u64(bu.a.token), p_opt_str(&bu.a.amount)]),
                ],
            )
        }
        Bole::Dp(v) => PField::Alternative(9, vec![p_bool(*v)]),
        Bole::Du(v) => PField::Alternative(10, vec![p_bool(*v)]),
        Bole::Pmv(v) => PField::Alternative(11, vec![p_u64(*v)]),
        Bole::Pma(v) => PField::Alternative(12, vec![p_u64(*v)]),
        Bole::Pmu(v) => PField::Alternative(13, vec![p_u64(*v)]),
        Bole::RateLimit(rl) => PField::Alternative(
            14,
            vec![
                p_opt_u64(rl.pmdl),
                p_opt_u64(rl.pmln),
                p_opt_pos_u64(rl.pmbm.map(|x| x.0.get())),
                p_opt_u64(rl.ubgln),
                p_opt_pos_u64(rl.ubglm.map(|x| x.0.get())),
                p_opt_u64(rl.ubuln),
                p_opt_pos_u64(rl.ubulm.map(|x| x.0.get())),
            ],
        ),
        Bole::Mbs(v) => PField::Alternative(15, vec![p_u64(*v)]),
        Bole::Adl(a) => PField::Alternative(16, vec![p_u64(a.t), p_u64(a.w)]),
        Bole::ResetIndex(ri) => PField::Alternative(17, vec![p_u64(ri.t), p_bool(ri.s)]),
    }
}

/// Convert any of the 114 `GlobalAction` variants into its validated `#115`
/// [`VtgP`] representation.
pub(super) fn global_action_to_vtg_p(action: &GlobalAction) -> Option<VtgP> {
    use GlobalAction::*;
    let (variant, fields): (u8, Vec<PField>) = match action {
        LowerA(s) => (0, vec![p_str(s)]),
        LowerB(v) => (1, vec![p_u64(*v)]),
        LowerC(m) => (
            2,
            vec![PField::Map(
                m.iter().map(|(k, &v)| (p_str(k), p_u64(v))).collect(),
            )],
        ),
        LowerD(s) => (3, vec![p_str(s)]),
        LowerE(v) => (4, vec![p_u64(*v)]),
        LowerF(s) => (5, vec![p_str(s)]),
        LowerG(mt) => (
            6,
            vec![PField::NamedPairs(
                mt.description.as_bytes().to_vec(),
                mt.tiers
                    .iter()
                    .map(|t| (t.lower_bound, t.max_leverage.0.get()))
                    .collect(),
            )],
        ),
        LowerH(m) => (
            7,
            vec![PField::Map(
                m.iter().map(|(k, v)| (p_str(k), p_u32(v.0.get()))).collect(),
            )],
        ),
        LowerJ(m) => (
            8,
            vec![PField::Map(
                m.iter().map(|(k, v)| (p_str(k), p_u8(v.0))).collect(),
            )],
        ),
        LowerK(v) => (9, vec![p_bool(*v)]),
        LowerL(set) => (
            10,
            vec![PField::Dwords(
                set.iter().map(|w| w.0.to_le_bytes()).collect(),
            )],
        ),
        LowerM(v) => (11, vec![p_u64(*v)]),
        LowerN(m) => (12, vec![p_map_str_bool(m)]),
        LowerO(p) => (13, vec![p_u64(p.0.get())]),
        LowerP(m) => (14, vec![p_map_str_bool(m)]),
        LowerQ(v) => (15, vec![p_u64(*v)]),
        LowerR(m) => (
            16,
            vec![PField::Map(
                m.iter()
                    .map(|(k, &v)| (PField::Value(k.0.to_vec()), p_bool(v)))
                    .collect(),
            )],
        ),
        LowerS(m) => (
            17,
            vec![PField::Map(
                m.iter().map(|(k, &v)| (p_addr(k.0), p_bool(v))).collect(),
            )],
        ),
        LowerT => (18, vec![]),
        LowerU(m) => (19, vec![p_map_str_str(m)]),
        LowerV(m) => (20, vec![p_map_str_str(m)]),
        LowerW(m) => (21, vec![p_map_str_str(m)]),
        LowerX(v) => (
            22,
            vec![PField::Words(v.iter().map(|x| x.to_le_bytes()).collect())],
        ),
        LowerY(v) => (23, vec![p_bool(*v)]),
        LowerZ(s) => (24, vec![p_str(s)]),
        QuarantineUser((u, b)) => (25, vec![p_addr(u.0), p_bool(*b)]),
        CancelUserOrders((u, w)) => (
            26,
            vec![
                p_addr(u.0),
                PField::Optional(w.map(|x| x.0.to_le_bytes().to_vec())),
            ],
        ),
        UserCanLiquidate((u, b)) => (27, vec![p_addr(u.0), p_bool(*b)]),
        UserIsUnrewarded((u, b)) => (28, vec![p_addr(u.0), p_bool(*b)]),
        E(v) => (29, vec![p_bool(*v)]),
        DeployGasAuctionChange((name, change)) => {
            let n = match name {
                AuctionName::H => 0,
                AuctionName::R => 1,
                AuctionName::S => 2,
            };
            (30, vec![p_u8(n), encode_optional_record(change)])
        }
        G(v) => (31, vec![p_u64(*v)]),
        H(vc) => {
            let side = vc.s.as_ref().map(|s| {
                vec![match s {
                    VaultSide::D => 0,
                    VaultSide::U => 1,
                }]
            });
            (
                32,
                vec![PField::Group(vec![
                    p_addr(vc.v.0),
                    p_opt_str(&vc.n),
                    p_opt_str(&vc.d),
                    p_opt_u64(vc.c),
                    p_opt_u64(vc.l),
                    p_opt_bool(vc.a),
                    p_opt_bool(vc.w),
                    p_bool(vc.p),
                    PField::Optional(side),
                ])],
            )
        }
        HaltPerpTrading(af) => (33, vec![p_u32(af.a.0), p_bool(af.i)]),
        J(ra) => {
            let mm = match ra.margin_mode {
                MarginMode::Normal => 0,
                MarginMode::NoCross => 1,
                MarginMode::StrictIsolated => 2,
            };
            (
                34,
                vec![PField::Group(vec![
                    p_str(&ra.coin),
                    p_u8(ra.sz_decimals.0),
                    p_str(&ra.oracle_px),
                    p_u32(ra.margin_table_id.0.get()),
                    p_u8(mm),
                ])],
            )
        }
        ModifyReferrer(r) => (35, vec![p_str(&r.c), p_opt_u64(r.n), p_addr(r.u.0)]),
        ModifyNonCirculatingSupply(s) => (
            36,
            vec![
                p_u64(s.t),
                PField::Addresses(s.a.iter().map(|u| u.0).collect()),
                PField::Addresses(s.r.iter().map(|u| u.0).collect()),
            ],
        ),
        ModifyBroadcaster((u, b)) => (37, vec![p_addr(u.0), p_bool(*b)]),
        ModifyCStakingPeriods(p) => (
            38,
            vec![
                p_opt_pos_u64(p.s.map(|x| x.0.get())),
                p_opt_pos_u64(p.j.map(|x| x.0.get())),
            ],
        ),
        CValidator(vc) => {
            let op = match &vc.a {
                ValidatorOperation::Register(r) => PField::Alternative(
                    0,
                    vec![
                        PField::Group(vec![
                            PField::Value(p_ip(&r.profile.node_ip)),
                            p_str(&r.profile.name),
                            p_str(&r.profile.description),
                            p_bool(r.profile.delegations_disabled),
                            p_u64(r.profile.commission_bps),
                            p_addr(r.profile.signer.0),
                        ]),
                        p_bool(r.unjailed),
                        p_u64(r.initial_wei),
                    ],
                ),
                ValidatorOperation::ChangeProfile(cp) => PField::Alternative(
                    1,
                    vec![
                        PField::Optional(cp.node_ip.as_ref().map(p_ip)),
                        p_opt_str(&cp.name),
                        p_opt_str(&cp.description),
                        p_bool(cp.unjailed),
                        p_opt_bool(cp.disable_delegations),
                        p_opt_u64(cp.commission_bps),
                        PField::Optional(cp.signer.map(|u| u.0.to_vec())),
                    ],
                ),
                ValidatorOperation::Unregister => PField::Alternative(2, vec![]),
            };
            (39, vec![op, p_addr(vc.c.0)])
        }
        P => (40, vec![]),
        Q(v) => (41, vec![p_opt_u64(*v)]),
        SetReserveAccumulator(r) => (42, vec![p_u64(r.o), p_str(&r.d), p_str(&r.m)]),
        UnjailSigner(s) => (43, vec![p_addr(s.s.0)]),
        T(v) => (44, vec![p_u64(*v)]),
        W(v) => (45, vec![p_u64(*v)]),
        X(v) => (46, vec![p_u64(*v)]),
        Y(v) => (47, vec![p_bool(*v)]),
        DisableCValidator((u, b)) => (48, vec![p_addr(u.0), p_bool(*b)]),
        DisableNodeIp((ip, b)) => (49, vec![PField::Value(p_ip(ip)), p_bool(*b)]),
        LowerBb(p) => (50, vec![p_u64(p.0.get())]),
        LowerCc(v) => (51, vec![p_u64(*v)]),
        SetMaxOiPerSecond((s, v)) => (52, vec![p_str(s), p_opt_u64(*v)]),
        LowerEe(v) => (53, vec![p_bool(*v)]),
        LowerFf(s) => (54, vec![p_opt_str(s)]),
        SetEvmBlockDuration(bd) => (55, vec![p_bool(bd.i), p_u64(bd.s.0.get())]),
        SetEvmPrecompileEnabled(p) => (56, vec![p_addr(p.a.0), p_bool(p.e)]),
        LowerIi(v) => (57, vec![p_bool(*v)]),
        LowerJj(p) => (58, vec![p_u8(p.0.get())]),
        LowerKk(v) => (59, vec![p_u64(*v)]),
        LowerMm(v) => (60, vec![p_u64(*v)]),
        EnableQuoteToken(tf) => (61, vec![p_u64(tf.t), p_bool(tf.a)]),
        LowerOo(v) => (62, vec![p_bool(*v)]),
        LowerPp(v) => (63, vec![p_bool(*v)]),
        SetPerpDexTransferLimits(tl) => (64, vec![p_opt_str(&tl.d), p_u64(tl.t), p_u64(tl.u)]),
        SetPerpDexOpenInterestSzCapPerPerp(c) => (65, vec![p_opt_str(&c.d), p_u64(c.o)]),
        SetPerpDexOpenInterestCap(c) => (66, vec![p_opt_str(&c.d), p_u64(c.o)]),
        SetPerpDexDailyPxRange(dr) => (67, vec![p_opt_str(&dr.d), p_u64(dr.r.0.get())]),
        SetPerpDexMaxNUsersWithPositions(ul) => (68, vec![p_opt_str(&ul.d), p_u64(ul.m)]),
        LowerVv(v) => (69, vec![p_bool(*v)]),
        LowerWw(m) => (70, vec![p_map_u64_bool(m)]),
        LowerXx(m) => (71, vec![p_map_u64_bool(m)]),
        SetCoreWriterActionEnabled(cw) => (72, vec![p_u8(cw.v.0), p_u64(cw.a), p_bool(cw.e)]),
        LowerZz(v) => (73, vec![p_bool(*v)]),
        Aa(v) => (74, vec![p_bool(*v)]),
        Bb(c) => {
            let alt = match c {
                Contract::Link(a) => PField::Alternative(0, vec![p_addr(a.a.0)]),
                Contract::Flag(v) => PField::Alternative(1, vec![p_bool(*v)]),
                Contract::Rows(m) => PField::Alternative(
                    2,
                    vec![PField::Map(
                        m.iter().map(|(k, &v)| (p_addr(k.0), p_u64(v))).collect(),
                    )],
                ),
                Contract::D => PField::Alternative(3, vec![]),
                Contract::B => PField::Alternative(4, vec![]),
                Contract::Other(v) => PField::Alternative(5, vec![p_bool(*v)]),
            };
            (75, vec![alt])
        }
        Cc(v) => (76, vec![p_bool(*v)]),
        Dd(b) => (77, vec![encode_bole(b)]),
        Ee(v) => (78, vec![p_bool(*v)]),
        Ff => (79, vec![]),
        SetHip3BackstopLiquidatorParams(b) => {
            let mode = b.m.as_ref().map(|m| {
                vec![match m {
                    BackstopMode::E => 0,
                    BackstopMode::X => 1,
                    BackstopMode::D => 2,
                }]
            });
            (
                80,
                vec![
                    PField::Optional(mode),
                    p_opt_str(&b.h),
                    p_opt_str(&b.s),
                    p_opt_u64(b.n),
                ],
            )
        }
        SetOutcomeFeeScale(fs) => (81, vec![p_str(&fs.scale)]),
        Jj(cm) => {
            let tag = match cm {
                CrossMargin::Disabled => 0,
                CrossMargin::ReduceOnly => 1,
                CrossMargin::Enabled => 2,
            };
            (82, vec![p_u8(tag)])
        }
        Kk(v) => (83, vec![p_bool(*v)]),
        Ll(o) => {
            let vk = outcome_to_vote_key(o);
            (84, vec![PField::Vote(VoteProjection::new(&vk)?)])
        }
        Oo(s) => (85, vec![p_str(s)]),
        Pp(p) => (86, vec![encode_record_choice(p)]),
        Qq(pd) => (
            87,
            vec![PField::Group(vec![
                p_opt_str(&pd.d),
                p_opt_str(&pd.upper_d),
                p_opt_str(&pd.r),
                p_opt_str(&pd.w),
                p_opt_bool(pd.e),
                p_opt_str(&pd.b),
                p_opt_u64(pd.m),
                p_opt_bool(pd.a),
                p_opt_str(&pd.upper_a),
            ])],
        ),
        Rr(v) => (88, vec![p_u64(*v)]),
        SetReferenceOracleConfig(oc) => (
            89,
            vec![
                encode_oracle_change(&oc.d),
                PField::Map(
                    oc.o.iter()
                        .map(|(k, v)| (p_str(k), encode_oracle_change(v)))
                        .collect(),
                ),
                PField::Map(
                    oc.s.iter()
                        .map(|(k, v)| {
                            let tag = match k {
                                ReferencePrice::UsdtUsdc => 0,
                                ReferencePrice::Native => 1,
                            };
                            (p_u8(tag), encode_oracle_change(v))
                        })
                        .collect(),
                ),
            ],
        ),
        SetOutcomeConstants(c) => (
            90,
            vec![
                p_opt_u64(c.mti),
                p_opt_u64(c.mdo),
                p_opt_u64(c.mdod),
                p_opt_u64(c.mnd),
                p_opt_u64(c.mao),
                p_opt_u64(c.mnao),
                p_opt_u64(c.mnaq),
                p_opt_bool(c.den),
            ],
        ),
        Vv(v) => (91, vec![p_bool(*v)]),
        Ww(m) => (
            92,
            vec![PField::Map(
                m.iter().map(|(k, &v)| (p_addr(k.0), p_bool(v))).collect(),
            )],
        ),
        SetHardPolicy(hp) => {
            let tn = match hp.n {
                TrackerName::D => 0,
                TrackerName::V => 1,
                TrackerName::L => 2,
                TrackerName::A => 3,
            };
            (93, vec![p_u8(tn), p_str(&hp.q), p_str(&hp.i)])
        }
        Yy(opt) => {
            let v = match opt {
                None => PField::Alternative(0, vec![]),
                Some(a) => PField::Alternative(1, vec![validator_action_to_pfield(a)?]),
            };
            (94, vec![v])
        }
        Zz(s) => (95, vec![p_str(s)]),
        ModifyCStakingChangeSignerDelays(d) => (96, vec![p_opt_str(&d.g), p_opt_str(&d.v)]),
        SetL1HashAdditionalRequirements(iv) => (97, vec![p_str(&iv.t)]),
        SetFinishedDepositVotePruneDuration(iv) => (98, vec![p_str(&iv.t)]),
        Fff(r) => {
            let mut buf = [0u8; 24];
            if let Routing::C(rt) = r {
                buf[0..4].copy_from_slice(&1u32.to_le_bytes());
                buf[8..16].copy_from_slice(&rt.i.to_le_bytes());
                buf[16..24].copy_from_slice(&rt.a.to_le_bytes());
            }
            (99, vec![PField::Value(buf.to_vec())])
        }
        Ggg(m) => (100, vec![p_map_str_opt_str(m)]),
        Hhh(s) => (101, vec![p_opt_str(s)]),
        Iii(m) => (102, vec![p_map_str_opt_str(m)]),
        Jjj(v) => (103, vec![p_bool(*v)]),
        Kkk(m) => (104, vec![encode_word_choice(m)]),
        SetAqav2InterestEnabled(f) => (105, vec![p_u64(f.t), p_bool(f.e)]),
        Mmm(m) => (106, vec![encode_word_choice(m)]),
        Nnn(v) => (107, vec![p_opt_u64(*v)]),
        Ooo(p) => (108, vec![p_u64(p.0.get())]),
        Ppp(m) => (109, vec![p_map_str_opt_str(m)]),
        Qqq(opt) => {
            let mut buf = [0u8; 16];
            if let Some(el) = opt {
                buf[0..8].copy_from_slice(&el.m.0.get().to_le_bytes());
                buf[8..16].copy_from_slice(&el.n.to_le_bytes());
            }
            (110, vec![PField::Value(buf.to_vec())])
        }
        Rrr(v) => (111, vec![p_bool(*v)]),
        Sss(v) => (112, vec![p_bool(*v)]),
        Ttt => (113, vec![]),
    };
    VtgP::new(variant, fields).ok()
}

/// Slot 32 (`vtg`, `#115` `0x57c0c70`).
pub(super) fn project_vtg(vtg: &Vtg) -> Option<Node> {
    let mut records = Vec::with_capacity(vtg.i.len());
    for st in vtg.i.values() {
        let candidate = match &st.qst {
            Quorum::Unresolved => None,
            Quorum::Resolved(action) => Some(global_action_to_vtg_p(action)?),
        };
        let mut entries = Vec::with_capacity(st.vts.len());
        for (action, votes) in &st.vts {
            let key = global_action_to_vtg_p(action)?;
            let first = votes.vks.keys().map(|d| d.0).collect();
            let second = votes.hvs.keys().map(|u| u.0).collect();
            entries.push((key, VtgEntryValue { first, second }));
        }
        records.push(VtgRecord { candidate, entries });
    }
    Some(reduce_vtg_tracker(&VtgTrackerRootInput {
        name: vtg.name.as_bytes().to_vec(),
        records,
    }))
}
