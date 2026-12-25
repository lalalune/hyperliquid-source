//! Pure-Rust `#![forbid(unsafe_code)]` Ethereum BN254 (alt_bn128) `ecPairing`
//! precompile (`0x08`), grounded in node #115 (`revm-precompile` EIP-197 /
//! EIP-1108 Istanbul gas schedule).
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - Scaled table (`0x46a0eb0..0x46a0fa1`): entry `0x6492fd0`, fn ptr slot
//!   `+0x18 = 0x6492fe8 -> 0x46e87a0`, divisor `+0x20 = 0x6492ff0 = 10`.
//! - Istanbul thunk (`0x46e87a0..0x46e87b4`): loads `per_pair = 0x84d0` (`34_000`)
//!   and `base = 0xafc8` (`45_000`), tail-jumps via GOT `0x64eaed0 -> 0x5c162b0`.
//! - Frontend `bn254::run_pair` (`0x5c162b0..0x5c165a6`): computes
//!   `k = input.len() / 192` and `gas = 45_000 + 34_000 * k`, checks `gas <= gas_limit`
//!   **before** checking `input.len() % 192 == 0` (`0x5c162c1..0x5c1631f`), then
//!   calls `DefaultCrypto` vtable `+0x40` (`0x64bffa0 -> 0x5bec910`) and returns
//!   32 bytes (`0x4576a0` = `1` on `true`, `0x457f80` = `0` on `false`).
//! - Backend `DefaultCrypto::bn254_pairing_check` (`0x5bec910..0x5bed5dc`):
//!   empty input returns `true`; every 192-byte pair validates `G1` (`0x5beaf10..0x5beb141`)
//!   and `G2` in EIP-197 coordinate order `x_im || x_re || y_im || y_re` (`< p`,
//!   on-curve `0x5bee7d0..0x5beef56`, `r`-torsion subgroup `0x64dfc50 -> 0x145df00..0x145e594`)
//!   **before** skipping pairs where `G1 == O || G2 == O` (`0x5bed21a`); runs optimal Ate
//!   `multi_miller_loop` (`0x5c331e0..0x5c3424f`) + `final_exponentiation`
//!   (`0x5c26360..0x5c26462`, `0x5c26470..0x5c26562`) over `Fp2 -> Fp6 -> Fp12`.

use crate::bn254::{decode_g1_affine, field, BN254_P, BN254_R_BE};
use crate::field256::Fp;
use crate::interpreter::PrecompileResult;
use crate::precompile_error::PrecompileError;

/// EIP-1108 Istanbul base gas cost of BN254 `ecPairing` (`#115` `0x46e87a8: mov $0xafc8, %r8d`).
pub const BN254_PAIRING_BASE_GAS: u64 = 45_000;

/// EIP-1108 Istanbul per-pair gas cost of BN254 `ecPairing` (`#115` `0x46e87a3: mov $0x84d0, %ecx`).
pub const BN254_PAIRING_PER_PAIR_GAS: u64 = 34_000;

/// Byte length of one `(G1, G2)` pairing input element (`64 + 128 = 192`).
pub const BN254_PAIRING_PAIR_LEN: usize = 192;

/// BN254 curve parameter `x = 4965661367192848881`.
const BN254_X: u64 = 0x44e9_92b4_4a69_09f1;

/// Optimal Ate loop parameter `6*x + 2 = 29793968203157093288` (65 bits).
const BN254_ATE_LOOP: u128 = 6 * (BN254_X as u128) + 2;

/// Twist curve coefficient `b' = 3 / (9 + u)` in `Fp2 = Fp[u]/(u^2 + 1)`.
const B_TWIST_LIMBS: ([u64; 4], [u64; 4]) = (
    [
        0x3267_e6dc_24a1_38e5,
        0xb5b4_c5e5_59db_efa3,
        0x81be_1899_1be0_6ac3,
        0x2b14_9d40_ceb8_aaae,
    ],
    [
        0xe4a2_bd06_85c3_15d2,
        0xa74f_a084_e52d_1852,
        0xcd2c_afad_eed8_fdf4,
        0x0097_13b0_3af0_fed4,
    ],
);

/// G2 Frobenius endomorphism constants `xi^((p^j - 1)/3)` and `xi^((p^j - 1)/2)` for `j = 1, 2`.
const FROB_G2_X1_LIMBS: ([u64; 4], [u64; 4]) = (
    [
        0x99e3_9557_176f_553d,
        0xb78c_c310_c2c3_330c,
        0x4c0b_ec3c_f559_b143,
        0x2fb3_4798_4f79_11f7,
    ],
    [
        0x1665_d51c_640f_cba2,
        0x32ae_2a1d_0b7c_9dce,
        0x4ba4_cc8b_d75a_0794,
        0x16c9_e550_61eb_ae20,
    ],
);

const FROB_G2_Y1_LIMBS: ([u64; 4], [u64; 4]) = (
    [
        0xdc54_0146_71a0_135a,
        0xdbaa_e0ed_a9c9_5998,
        0xdc5e_c698_b6e2_f9b9,
        0x063c_f305_489a_f5dc,
    ],
    [
        0x82d3_7f63_2623_b0e3,
        0x2180_7dc9_8fa2_5bd2,
        0x0704_b5a7_ec79_6f2b,
        0x07c0_3cbc_ac41_049a,
    ],
);

const FROB_G2_X2_LIMBS: ([u64; 4], [u64; 4]) = (
    [
        0xe4bd_44e5_607c_fd48,
        0xc28f_069f_bb96_6e3d,
        0x5e6d_d9e7_e0ac_ccb0,
        0x3064_4e72_e131_a029,
    ],
    [0, 0, 0, 0],
);

const FROB_G2_Y2_LIMBS: ([u64; 4], [u64; 4]) = (
    [
        0x3c20_8c16_d87c_fd46,
        0x9781_6a91_6871_ca8d,
        0xb850_45b6_8181_585d,
        0x3064_4e72_e131_a029,
    ],
    [0, 0, 0, 0],
);

/// `Fp12` Frobenius constants `gamma[j - 1][k - 1] = xi^(k * (p^j - 1) / 6)` for `j in 1..=3`, `k in 1..=5`.
const GAMMA_LIMBS: [[([u64; 4], [u64; 4]); 5]; 3] = [
    // j = 1
    [
        (
            [
                0xd60b_35da_dcc9_e470,
                0x5c52_1e08_292f_2176,
                0xe8b9_9fdd_76e6_8b60,
                0x1284_b71c_2865_a7df,
            ],
            [
                0xca5c_f05f_80f3_62ac,
                0x7479_9277_8eee_c7e5,
                0xa632_7cfe_1215_0b8e,
                0x2469_96f3_b4fa_e7e6,
            ],
        ),
        FROB_G2_X1_LIMBS,
        FROB_G2_Y1_LIMBS,
        (
            [
                0x848a_1f55_921e_a762,
                0xd333_65f7_be94_ec72,
                0x80f3_c0b7_5a18_1e84,
                0x05b5_4f5e_64ee_a801,
            ],
            [
                0xc13b_4711_cd2b_8126,
                0x3685_d2ea_1bde_c763,
                0x9f3a_80b0_3b0b_1c92,
                0x2c14_5edb_e7fd_8aee,
            ],
        ),
        (
            [
                0x2ea2_c810_eab7_692f,
                0x425c_459b_55aa_1bd3,
                0xe93a_3661_a435_3ff4,
                0x0183_c1e7_4f79_8649,
            ],
            [
                0x24c6_b8ee_6e0c_2c4b,
                0xb080_cb99_678e_2ac0,
                0xa27f_b246_c772_9f7d,
                0x12ac_f2ca_76fd_0675,
            ],
        ),
    ],
    // j = 2
    [
        (
            [
                0xe4bd_44e5_607c_fd49,
                0xc28f_069f_bb96_6e3d,
                0x5e6d_d9e7_e0ac_ccb0,
                0x3064_4e72_e131_a029,
            ],
            [0, 0, 0, 0],
        ),
        FROB_G2_X2_LIMBS,
        FROB_G2_Y2_LIMBS,
        (
            [
                0x5763_4731_77ff_fffe,
                0xd4f2_63f1_acdb_5c4f,
                0x59e2_6bce_a0d4_8bac,
                0,
            ],
            [0, 0, 0, 0],
        ),
        (
            [
                0x5763_4731_77ff_ffff,
                0xd4f2_63f1_acdb_5c4f,
                0x59e2_6bce_a0d4_8bac,
                0,
            ],
            [0, 0, 0, 0],
        ),
    ],
    // j = 3
    [
        (
            [
                0xe86f_7d39_1ed4_a67f,
                0x894c_b38d_be55_d24a,
                0xefe9_608c_d0ac_aa90,
                0x19dc_81cf_cc82_e4bb,
            ],
            [
                0x7694_aa2b_f4c0_c101,
                0x7f03_a5e3_97d4_39ec,
                0x06cb_eee3_3576_139d,
                0x00ab_f8b6_0be7_7d73,
            ],
        ),
        (
            [
                0x7b74_6ee8_7bdc_fb6d,
                0x805f_fd3d_5d69_42d3,
                0xbaff_1c77_959f_25ac,
                0x0856_e078_b755_ef0a,
            ],
            [
                0x380c_ab2b_aaa5_86de,
                0x0fdf_31bf_98ff_2631,
                0xa9f3_0e6d_ec26_094f,
                0x04f1_de41_b3d1_766f,
            ],
        ),
        (
            [
                0x5fcc_8ad0_66dc_e9ed,
                0xbbd6_89a3_bea8_70f4,
                0xdbf1_7f1d_ca9e_5ea3,
                0x2a27_5b6d_9896_aa4c,
            ],
            [
                0xb94d_0cb3_b259_4c64,
                0x7600_ecc7_d8cf_6eba,
                0xb14b_900e_9507_e932,
                0x28a4_11b6_34f0_9b8f,
            ],
        ),
        (
            [
                0x0e1a_92bc_3ccb_f066,
                0xe633_0945_75b0_6bcb,
                0x19be_e0f7_b5b2_444e,
                0x0bc5_8c66_11c0_8dab,
            ],
            [
                0x5fe3_ed9d_730c_239f,
                0xa44a_9e08_737f_96e5,
                0xfeb0_f6ef_0cd2_1d04,
                0x23d5_e999_e191_0a12,
            ],
        ),
        (
            [
                0xebde_8470_7626_1b43,
                0x2ed6_8098_967c_84a5,
                0x7116_99fa_3b4d_3f69,
                0x13c4_9044_952c_0905,
            ],
            [
                0x1f25_0413_8428_2499,
                0x3e2d_daea_2002_8021,
                0x9fb1_b228_2a48_633d,
                0x16db_366a_59b1_dd0b,
            ],
        ),
    ],
];

// ---- Fp2 = Fp[u] / (u^2 + 1) -----------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fp2 {
    c0: Fp,
    c1: Fp,
}

impl Fp2 {
    const ZERO: Self = Self { c0: Fp::ZERO, c1: Fp::ZERO };
    const ONE: Self = Self { c0: Fp::one(&BN254_P), c1: Fp::ZERO };

    #[inline]
    fn from_limbs(pair: ([u64; 4], [u64; 4])) -> Self {
        Self {
            c0: Fp::from_limbs_strict(pair.0, &BN254_P).expect("canonical BN254 Fp constant"),
            c1: Fp::from_limbs_strict(pair.1, &BN254_P).expect("canonical BN254 Fp constant"),
        }
    }

    #[inline]
    const fn is_zero(self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.add(rhs.c0, &BN254_P),
            c1: self.c1.add(rhs.c1, &BN254_P),
        }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.sub(rhs.c0, &BN254_P),
            c1: self.c1.sub(rhs.c1, &BN254_P),
        }
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            c0: self.c0.neg(&BN254_P),
            c1: self.c1.neg(&BN254_P),
        }
    }

    #[inline]
    fn double(self) -> Self {
        Self {
            c0: self.c0.double(&BN254_P),
            c1: self.c1.double(&BN254_P),
        }
    }

    #[inline]
    fn triple(self) -> Self {
        Self {
            c0: self.c0.triple(&BN254_P),
            c1: self.c1.triple(&BN254_P),
        }
    }

    #[inline]
    fn conj(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(&BN254_P),
        }
    }

    #[inline]
    fn mul_fp(self, k: Fp) -> Self {
        Self {
            c0: self.c0.mul(k, &BN254_P),
            c1: self.c1.mul(k, &BN254_P),
        }
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let aa = self.c0.mul(rhs.c0, &BN254_P);
        let bb = self.c1.mul(rhs.c1, &BN254_P);
        let c0 = aa.sub(bb, &BN254_P);
        let c1 = self
            .c0
            .add(self.c1, &BN254_P)
            .mul(rhs.c0.add(rhs.c1, &BN254_P), &BN254_P)
            .sub(aa, &BN254_P)
            .sub(bb, &BN254_P);
        Self { c0, c1 }
    }

    #[inline]
    fn square(self) -> Self {
        let ab = self.c0.mul(self.c1, &BN254_P);
        let c0 = self.c0.add(self.c1, &BN254_P).mul(self.c0.sub(self.c1, &BN254_P), &BN254_P);
        let c1 = ab.double(&BN254_P);
        Self { c0, c1 }
    }

    /// Multiply by the cubic non-residue `xi = 9 + u`: `(9*c0 - c1) + (c0 + 9*c1)*u`.
    #[inline]
    fn mul_xi(self) -> Self {
        let c0_9 = self.c0.double(&BN254_P).double(&BN254_P).double(&BN254_P).add(self.c0, &BN254_P);
        let c1_9 = self.c1.double(&BN254_P).double(&BN254_P).double(&BN254_P).add(self.c1, &BN254_P);
        Self {
            c0: c0_9.sub(self.c1, &BN254_P),
            c1: self.c0.add(c1_9, &BN254_P),
        }
    }

    fn invert(self) -> Option<Self> {
        let norm = self.c0.square(&BN254_P).add(self.c1.square(&BN254_P), &BN254_P);
        let inv = norm.invert(&BN254_P)?;
        Some(Self {
            c0: self.c0.mul(inv, &BN254_P),
            c1: self.c1.neg(&BN254_P).mul(inv, &BN254_P),
        })
    }
}

// ---- Fp6 = Fp2[v] / (v^3 - xi) ---------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fp6 {
    c0: Fp2,
    c1: Fp2,
    c2: Fp2,
}

impl Fp6 {
    const ZERO: Self = Self { c0: Fp2::ZERO, c1: Fp2::ZERO, c2: Fp2::ZERO };
    const ONE: Self = Self { c0: Fp2::ONE, c1: Fp2::ZERO, c2: Fp2::ZERO };

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.add(rhs.c0),
            c1: self.c1.add(rhs.c1),
            c2: self.c2.add(rhs.c2),
        }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.sub(rhs.c0),
            c1: self.c1.sub(rhs.c1),
            c2: self.c2.sub(rhs.c2),
        }
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
            c2: self.c2.neg(),
        }
    }

    #[inline]
    fn mul_v(self) -> Self {
        Self {
            c0: self.c2.mul_xi(),
            c1: self.c0,
            c2: self.c1,
        }
    }

    fn mul(self, rhs: Self) -> Self {
        let t0 = self.c0.mul(rhs.c0);
        let t1 = self.c1.mul(rhs.c1);
        let t2 = self.c2.mul(rhs.c2);
        let c0 = t0.add(self.c1.add(self.c2).mul(rhs.c1.add(rhs.c2)).sub(t1).sub(t2).mul_xi());
        let c1 = self.c0.add(self.c1).mul(rhs.c0.add(rhs.c1)).sub(t0).sub(t1).add(t2.mul_xi());
        let c2 = self.c0.add(self.c2).mul(rhs.c0.add(rhs.c2)).sub(t0).sub(t2).add(t1);
        Self { c0, c1, c2 }
    }

    fn square(self) -> Self {
        let s0 = self.c0.square();
        let ab = self.c0.mul(self.c1);
        let s1 = ab.double();
        let s2 = self.c0.sub(self.c1).add(self.c2).square();
        let bc = self.c1.mul(self.c2);
        let s3 = bc.double();
        let s4 = self.c2.square();
        Self {
            c0: s3.mul_xi().add(s0),
            c1: s4.mul_xi().add(s1),
            c2: s1.add(s2).add(s3).sub(s0).sub(s4),
        }
    }

    fn invert(self) -> Option<Self> {
        let v0 = self.c0.square().sub(self.c1.mul(self.c2).mul_xi());
        let v1 = self.c2.square().mul_xi().sub(self.c0.mul(self.c1));
        let v2 = self.c1.square().sub(self.c0.mul(self.c2));
        let t = self
            .c0
            .mul(v0)
            .add(self.c2.mul(v1).add(self.c1.mul(v2)).mul_xi())
            .invert()?;
        Some(Self {
            c0: v0.mul(t),
            c1: v1.mul(t),
            c2: v2.mul(t),
        })
    }
}

// ---- Fp12 = Fp6[w] / (w^2 - v) ---------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fp12 {
    c0: Fp6,
    c1: Fp6,
}

impl Fp12 {
    const ONE: Self = Self { c0: Fp6::ONE, c1: Fp6::ZERO };

    #[inline]
    fn conj(self) -> Self {
        Self { c0: self.c0, c1: self.c1.neg() }
    }

    fn mul(self, rhs: Self) -> Self {
        let t0 = self.c0.mul(rhs.c0);
        let t1 = self.c1.mul(rhs.c1);
        Self {
            c0: t0.add(t1.mul_v()),
            c1: self.c0.add(self.c1).mul(rhs.c0.add(rhs.c1)).sub(t0).sub(t1),
        }
    }

    fn square(self) -> Self {
        let ab = self.c0.mul(self.c1);
        let c0 = self
            .c0
            .add(self.c1)
            .mul(self.c0.add(self.c1.mul_v()))
            .sub(ab)
            .sub(ab.mul_v());
        let c1 = ab.add(ab);
        Self { c0, c1 }
    }

    fn invert(self) -> Option<Self> {
        let t = self.c0.square().sub(self.c1.square().mul_v()).invert()?;
        Some(Self {
            c0: self.c0.mul(t),
            c1: self.c1.mul(t).neg(),
        })
    }

    /// Frobenius endomorphism `self^(p^power)` for `power in 1..=3`.
    fn frobenius(self, power: usize) -> Self {
        let g = &GAMMA_LIMBS[power - 1];
        let map = |x: Fp2| if power & 1 == 1 { x.conj() } else { x };
        let c0 = Fp6 {
            c0: map(self.c0.c0),
            c1: map(self.c0.c1).mul(Fp2::from_limbs(g[1])),
            c2: map(self.c0.c2).mul(Fp2::from_limbs(g[3])),
        };
        let c1 = Fp6 {
            c0: map(self.c1.c0).mul(Fp2::from_limbs(g[0])),
            c1: map(self.c1.c1).mul(Fp2::from_limbs(g[2])),
            c2: map(self.c1.c2).mul(Fp2::from_limbs(g[4])),
        };
        Self { c0, c1 }
    }

    fn pow_u64(self, exp: u64) -> Self {
        let mut acc = Self::ONE;
        let mut started = false;
        for bit in (0..64).rev() {
            if started {
                acc = acc.square();
            }
            if (exp >> bit) & 1 != 0 {
                acc = if started { acc.mul(self) } else { self };
                started = true;
            }
        }
        acc
    }
}

// ---- G2 on E'(Fp2): y^2 = x^3 + 3 / (9 + u) --------------------------------------------

#[derive(Clone, Copy, Debug)]
struct G2Jacobian {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

impl G2Jacobian {
    const INFINITY: Self = Self { x: Fp2::ZERO, y: Fp2::ZERO, z: Fp2::ZERO };

    #[inline]
    const fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    #[inline]
    const fn from_affine(x: Fp2, y: Fp2) -> Self {
        Self { x, y, z: Fp2::ONE }
    }

    fn double(&self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = self.x.add(b).square().sub(a).sub(c).double();
        let e = a.triple();
        let f = e.square();
        let x3 = f.sub(d.double());
        let eight_c = c.double().double().double();
        let y3 = e.mul(d.sub(x3)).sub(eight_c);
        let z3 = self.y.mul(self.z).double();
        Self { x: x3, y: y3, z: z3 }
    }

    fn add(&self, other: &Self) -> Self {
        if self.is_infinity() {
            return *other;
        }
        if other.is_infinity() {
            return *self;
        }
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = other.x.mul(z1z1);
        let s1 = self.y.mul(other.z).mul(z2z2);
        let s2 = other.y.mul(self.z).mul(z1z1);
        if u1 == u2 {
            return if s1 == s2 { self.double() } else { Self::INFINITY };
        }
        let h = u2.sub(u1);
        let i = h.double().square();
        let j = h.mul(i);
        let r = s2.sub(s1).double();
        let v = u1.mul(i);
        let x3 = r.square().sub(j).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(j).double());
        let z3 = self.z.add(other.z).square().sub(z1z1).sub(z2z2).mul(h);
        Self { x: x3, y: y3, z: z3 }
    }

    fn scalar_mul(&self, scalar_be: &[u8; 32]) -> Self {
        if self.is_infinity() {
            return Self::INFINITY;
        }
        let mut acc = Self::INFINITY;
        for &byte in scalar_be {
            for bit in (0..8).rev() {
                if !acc.is_infinity() {
                    acc = acc.double();
                }
                if (byte >> bit) & 1 != 0 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    /// Jacobian doubling plus tangent line evaluation at affine `P = (px, py)` in `G1`.
    fn double_and_line(&self, px: Fp, py: Fp) -> (Self, Fp12) {
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = self.x.add(b).square().sub(a).sub(c).double();
        let e = a.triple();
        let f = e.square();
        let x3 = f.sub(d.double());
        let eight_c = c.double().double().double();
        let y3 = e.mul(d.sub(x3)).sub(eight_c);
        let z3 = self.y.mul(self.z).double();

        let z2 = self.z.square();
        let l0 = z3.mul(z2).mul_fp(py);
        let lw = e.mul(z2).mul_fp(px).neg();
        let lw3 = e.mul(self.x).sub(b.double());
        let line = Fp12 {
            c0: Fp6 { c0: l0, c1: Fp2::ZERO, c2: Fp2::ZERO },
            c1: Fp6 { c0: lw, c1: lw3, c2: Fp2::ZERO },
        };
        (Self { x: x3, y: y3, z: z3 }, line)
    }

    /// Mixed Jacobian-affine addition `self + (qx, qy)` plus secant line evaluation
    /// at affine `P = (px, py)` in `G1`.
    fn add_and_line(&self, qx: Fp2, qy: Fp2, px: Fp, py: Fp) -> (Self, Fp12) {
        let z1z1 = self.z.square();
        let u2 = qx.mul(z1z1);
        let s2 = qy.mul(self.z).mul(z1z1);
        let h = u2.sub(self.x);
        let r = s2.sub(self.y);
        let hh = h.square();
        let hhh = h.mul(hh);
        let v = self.x.mul(hh);
        let x3 = r.square().sub(hhh).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(self.y.mul(hhh));
        let z3 = self.z.mul(h);

        let l0 = z3.mul_fp(py);
        let lw = r.mul_fp(px).neg();
        let lw3 = r.mul(qx).sub(z3.mul(qy));
        let line = Fp12 {
            c0: Fp6 { c0: l0, c1: Fp2::ZERO, c2: Fp2::ZERO },
            c1: Fp6 { c0: lw, c1: lw3, c2: Fp2::ZERO },
        };
        (Self { x: x3, y: y3, z: z3 }, line)
    }
}

/// Decode a 128-byte EIP-197 BN254 G2 point (`x_im || x_re || y_im || y_re`),
/// enforcing `< p`, on-curve `y^2 == x^3 + 3 / (9 + u)` (`#115` `0x5bee7d0`),
/// and `r`-torsion subgroup membership `r * Q == O` (`#115` `0x145df00`).
fn decode_g2_affine(bytes: &[u8; 128]) -> Result<Option<(Fp2, Fp2)>, PrecompileError> {
    let x_im = field(bytes[0..32].try_into().expect("32B"))?;
    let x_re = field(bytes[32..64].try_into().expect("32B"))?;
    let y_im = field(bytes[64..96].try_into().expect("32B"))?;
    let y_re = field(bytes[96..128].try_into().expect("32B"))?;
    let x = Fp2 { c0: x_re, c1: x_im };
    let y = Fp2 { c0: y_re, c1: y_im };
    if x.is_zero() && y.is_zero() {
        return Ok(None);
    }
    let b_twist = Fp2::from_limbs(B_TWIST_LIMBS);
    if y.square() != x.square().mul(x).add(b_twist) {
        return Err(PrecompileError::Bn254AffineGFailedToCreate);
    }
    if !G2Jacobian::from_affine(x, y).scalar_mul(&BN254_R_BE).is_infinity() {
        return Err(PrecompileError::Bn254AffineGFailedToCreate);
    }
    Ok(Some((x, y)))
}

type G1Affine = (Fp, Fp);
type G2Affine = (Fp2, Fp2);

/// Optimal Ate multi-Miller loop across all non-infinity `(P, Q)` pairs.
fn multi_miller_loop(pairs: &[(G1Affine, G2Affine)]) -> Fp12 {
    let mut ts: Vec<G2Jacobian> = pairs
        .iter()
        .map(|&(_, (qx, qy))| G2Jacobian::from_affine(qx, qy))
        .collect();
    let mut f = Fp12::ONE;

    // Leading bit of BN254_ATE_LOOP (65 bits) is bit 64; iterate bits 63..=0.
    for bit in (0..64).rev() {
        f = f.square();
        let bit_set = (BN254_ATE_LOOP >> bit) & 1 != 0;
        for (idx, &((px, py), (qx, qy))) in pairs.iter().enumerate() {
            let (next_t, line) = ts[idx].double_and_line(px, py);
            ts[idx] = next_t;
            f = f.mul(line);
            if bit_set {
                let (next_t, line) = ts[idx].add_and_line(qx, qy, px, py);
                ts[idx] = next_t;
                f = f.mul(line);
            }
        }
    }

    // Two final Frobenius steps: Q1 = pi_p(Q), Q2 = -pi_p^2(Q).
    let fx1 = Fp2::from_limbs(FROB_G2_X1_LIMBS);
    let fy1 = Fp2::from_limbs(FROB_G2_Y1_LIMBS);
    let fx2 = Fp2::from_limbs(FROB_G2_X2_LIMBS);
    let fy2 = Fp2::from_limbs(FROB_G2_Y2_LIMBS);
    for (idx, &((px, py), (qx, qy))) in pairs.iter().enumerate() {
        let q1x = qx.conj().mul(fx1);
        let q1y = qy.conj().mul(fy1);
        let (next_t, line) = ts[idx].add_and_line(q1x, q1y, px, py);
        ts[idx] = next_t;
        f = f.mul(line);

        let q2x = qx.mul(fx2);
        let q2y = qy.mul(fy2).neg();
        let (next_t, line) = ts[idx].add_and_line(q2x, q2y, px, py);
        ts[idx] = next_t;
        f = f.mul(line);
    }
    f
}

/// Exact BN254 final exponentiation `f^((p^12 - 1) / r)`.
fn final_exponentiation(f: Fp12) -> Option<Fp12> {
    // Easy part: f1 = f^(p^6 - 1), f2 = f1^(p^2 + 1) (now in cyclotomic subgroup).
    let f1 = f.conj().mul(f.invert()?);
    let f2 = f1.frobenius(2).mul(f1);

    // Hard part: f2^((p^4 - p^2 + 1)/r) using the exact base-p decomposition
    //   l0 = -36x^3 - 30x^2 - 18x - 2
    //   l1 = -36x^3 - 18x^2 - 12x + 1
    //   l2 =   6x^2 + 1
    //   l3 =   1
    let fx = f2.pow_u64(BN254_X);
    let fx2 = fx.pow_u64(BN254_X);
    let fx3 = fx2.pow_u64(BN254_X);
    let fp = f2.frobenius(1);
    let fp2 = f2.frobenius(2);
    let fp3 = f2.frobenius(3);
    let fx_p = fx.frobenius(1);
    let fx2_p = fx2.frobenius(1);
    let fx3_p = fx3.frobenius(1);
    let fx2_p2 = fx2.frobenius(2);

    let t36 = fx3.mul(fx3_p).conj();
    let t30 = fx2.conj();
    let t18 = fx.mul(fx2_p).conj();
    let t12 = fx_p.conj();
    let t6 = fx2_p2;

    let b2 = t36.mul(t30);
    let b1 = t36.mul(t18).mul(t12);
    let b0 = t30.mul(t18).mul(t6);
    let inner = b2.square().mul(b1).square().mul(b0);
    let s2 = inner.square();
    let pow6 = s2.square().mul(s2);

    Some(pow6.mul(fp).mul(fp2).mul(fp3).mul(f2.conj().square()))
}

/// Compute EIP-1108 Istanbul gas `45_000 + 34_000 * (input_len / 192)`, returning
/// `None` on `u64` overflow (`#115` `0x5c162c1..0x5c162ed`).
pub const fn bn254_pairing_gas(input_len: usize) -> Option<u64> {
    let pairs = (input_len / BN254_PAIRING_PAIR_LEN) as u64;
    let Some(pair_gas) = pairs.checked_mul(BN254_PAIRING_PER_PAIR_GAS) else {
        return None;
    };
    pair_gas.checked_add(BN254_PAIRING_BASE_GAS)
}

/// Validate all `(G1, G2)` pairs and evaluate the EIP-197 pairing product check.
/// Returns an error if `input.len() % 192 != 0` or any `G1` or `G2` point is invalid
/// (including off-subgroup `G2` points paired with `G1 == O`).
pub fn bn254_pairing_check(input: &[u8]) -> Result<bool, PrecompileError> {
    if !input.len().is_multiple_of(BN254_PAIRING_PAIR_LEN) {
        return Err(PrecompileError::Bn254PairLength);
    }
    let mut pairs = Vec::with_capacity(input.len() / BN254_PAIRING_PAIR_LEN);
    for chunk in input.chunks_exact(BN254_PAIRING_PAIR_LEN) {
        let g1_bytes: &[u8; 64] = chunk[0..64].try_into().expect("64B");
        let g2_bytes: &[u8; 128] = chunk[64..192].try_into().expect("128B");
        let p = decode_g1_affine(g1_bytes)?;
        let q = decode_g2_affine(g2_bytes)?;
        if let (Some(p_aff), Some(q_aff)) = (p, q) {
            pairs.push((p_aff, q_aff));
        }
    }
    if pairs.is_empty() {
        return Ok(true);
    }
    let miller = multi_miller_loop(&pairs);
    // The product of the line values of points on the curve is not 0, so it has an inverse.
    Ok(final_exponentiation(miller) == Some(Fp12::ONE))
}

/// Execute precompile `0x08` (`ecPairing`) matching `#115` `0x46e87a0 -> 0x5c162b0 -> 0x5bec910`.
pub fn run_bn254_pairing(input: &[u8], gas_limit: u64) -> PrecompileResult {
    // #115 `0x5c162c1..0x5c1631f`: gas check runs BEFORE `input.len() % 192 == 0`!
    let Some(gas_used) = bn254_pairing_gas(input.len()) else {
        return PrecompileResult::OutOfGas;
    };
    if gas_used > gas_limit {
        return PrecompileResult::OutOfGas;
    }
    match bn254_pairing_check(input) {
        Ok(ok) => {
            let mut out = vec![0u8; 32];
            out[31] = u8::from(ok);
            PrecompileResult::Ok { gas_used, output: out }
        }
        Err(error) => PrecompileResult::Failed(Some(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp12_tower_inversion_and_frobenius_identities() {
        let a = Fp12 {
            c0: Fp6 {
                c0: Fp2 { c0: Fp::from_u64(1, &BN254_P), c1: Fp::from_u64(2, &BN254_P) },
                c1: Fp2 { c0: Fp::from_u64(3, &BN254_P), c1: Fp::from_u64(4, &BN254_P) },
                c2: Fp2 { c0: Fp::from_u64(5, &BN254_P), c1: Fp::from_u64(6, &BN254_P) },
            },
            c1: Fp6 {
                c0: Fp2 { c0: Fp::from_u64(7, &BN254_P), c1: Fp::from_u64(8, &BN254_P) },
                c1: Fp2 { c0: Fp::from_u64(9, &BN254_P), c1: Fp::from_u64(10, &BN254_P) },
                c2: Fp2 { c0: Fp::from_u64(11, &BN254_P), c1: Fp::from_u64(12, &BN254_P) },
            },
        };
        assert_eq!(a.mul(a.invert().unwrap()), Fp12::ONE);
        assert_eq!(a.square(), a.mul(a));
        assert_eq!(a.frobenius(2), a.frobenius(1).frobenius(1));
        assert_eq!(a.frobenius(3), a.frobenius(2).frobenius(1));
        // (a^(p^6 - 1))^(p^2 + 1) lies in cyclotomic subgroup: inverse == conjugate.
        let f1 = a.conj().mul(a.invert().unwrap());
        let f2 = f1.frobenius(2).mul(f1);
        assert_eq!(f2.invert().unwrap(), f2.conj());
        assert_ne!(final_exponentiation(a).unwrap(), Fp12::ONE);
    }

    #[test]
    fn gas_precedes_length_check_matching_node115() {
        // len = 1 -> k = 0 -> gas = 45_000: OOG at 44_999, Failed at 45_000.
        assert_eq!(run_bn254_pairing(&[1], BN254_PAIRING_BASE_GAS - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bn254_pairing(&[1], BN254_PAIRING_BASE_GAS), PrecompileResult::Failed(Some(_))));
        // len = 193 -> k = 1 -> gas = 79_000: OOG at 78_999, Failed at 79_000.
        let gas1 = BN254_PAIRING_BASE_GAS + BN254_PAIRING_PER_PAIR_GAS;
        assert_eq!(run_bn254_pairing(&[0; 193], gas1 - 1), PrecompileResult::OutOfGas);
        assert!(matches!(run_bn254_pairing(&[0; 193], gas1), PrecompileResult::Failed(Some(_))));
    }
}
