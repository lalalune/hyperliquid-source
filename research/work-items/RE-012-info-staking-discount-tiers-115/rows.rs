// SPDX-License-Identifier: MIT
//! Static layout probe for the userFees projection and its zero-prefixed tiers.
//! Only the observed offsets participate. The extra input words are opaque.
#[repr(C)]
pub struct Schedule {
    vip: Vec<Vip>,
    mm: Vec<Maker>,
    staking: Vec<Stored>,
    gap: [u64; 4],
    cross: f64,
    add: f64,
    spot_cross: f64,
    spot_add: f64,
    referral: f64,
}
#[repr(C)]
pub struct Vip {
    rates: [f64; 4],
    threshold: u64,
    extra: u64,
}
pub struct Maker(f64, f64);
pub struct Stored(f64, f64);
#[derive(Clone, Copy)]
pub struct Stake {
    pub bps_of_max_supply: f64,
    pub discount: f64,
}
pub struct Tiers {
    pub vip: Vec<View>,
    pub mm: Vec<MakerView>,
}
pub struct View {
    pub threshold: f64,
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}
pub struct MakerView(pub f64, pub f64);
pub struct Reply {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
    pub tiers: Tiers,
    pub referral: f64,
    pub staking: Vec<Stake>,
}
#[no_mangle]
pub fn fees(s: &Schedule) -> Reply {
    Reply::from(s)
}
impl From<&Schedule> for Reply {
    fn from(s: &Schedule) -> Self {
        Reply {
            cross: s.cross,
            add: s.add,
            spot_cross: s.spot_cross,
            spot_add: s.spot_add,
            tiers: Tiers {
                vip: s
                    .vip
                    .iter()
                    .map(|v| View {
                        threshold: v.threshold as f64 / 1e6,
                        cross: v.rates[0],
                        add: v.rates[1],
                        spot_cross: v.rates[2],
                        spot_add: v.rates[3],
                    })
                    .collect(),
                mm: s.mm.iter().map(|m| MakerView(m.0, m.1)).collect(),
            },
            referral: s.referral,
            staking: {
                let rows = s.staking.iter().map(|v| Stake {
                    bps_of_max_supply: v.0,
                    discount: v.1,
                });
                #[cfg(skip_zero)]
                let iter = rows;
                #[cfg(not(skip_zero))]
                let iter = std::iter::once(Stake {
                    bps_of_max_supply: 0.,
                    discount: 0.,
                })
                .chain(rows);
                iter.collect()
            },
        }
    }
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Stored>() == 16 && size_of::<Stake>() == 16);
    assert!(size_of::<Vip>() == 48 && size_of::<View>() == 40);
    assert!(size_of::<Reply>() == 112);
    assert!(offset_of!(Reply, staking) == 48 && offset_of!(Schedule, staking) == 48);
    assert!(offset_of!(Reply, cross) == 72 && offset_of!(Reply, referral) == 104);
    assert!(offset_of!(Schedule, cross) == 104 && offset_of!(Schedule, referral) == 136);
};
