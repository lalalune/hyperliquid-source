//! Pure-Rust `#![forbid(unsafe_code)]` BLS12-381 optimal Ate pairing (`F_{p^6}`,
//! `F_{p^12}`, zero-inversion Jacobian Miller loop, and Hayashida-Hayasaka-Teruya 2020
//! cyclotomic final exponentiation).
//!
//! Tower construction:
//! - `F_{p^2} = F_p[u] / (u^2 + 1)`
//! - `F_{p^6} = F_{p^2}[v] / (v^3 - (1 + u))`
//! - `F_{p^12} = F_{p^6}[w] / (w^2 - v)`
//!
//! Node #115 anchors (`artifacts/node/115/hl-node`):
//! - `0x0f` `BLS12_PAIRING_CHECK` (`0x64c08d0 -> 0x5c1afd0 -> 0x5c1b070 -> 0x5c1d370..0x5c1e632`):
//!   length (`len != 0 && len % 384 == 0`) checked before gas (`37_700 + 32_600 * k`);
//!   all `k` pairs decoded & subgroup-checked before skipping infinity pairs.
//! - Curve seed `x = -0xd201_0000_0001_0000 < 0`: Miller loop runs over `|x|` followed
//!   by `Fp12` conjugation (`f^{p^6}`), then easy part `(p^6 - 1)(p^2 + 1)` and HHT 2020
//!   hard part `(x - 1)^2 (x + p) (x^2 + p^2 - 1) + 3 = 3 * (p^4 - p^2 + 1) / r`.

use super::curve::{G1Affine, G2Affine, BLS12_381_X_ABS};
use super::fp::{Fp, Fp2};

/// Frobenius constants `gamma_j = (1 + u)^{j * (p - 1) / 6}` in Montgomery form (`j = 1..=5`).
const FROB_C1: Fp2 = Fp2::new(
    Fp([
        0x0708_9552_b319_d465,
        0xc669_5f92_b50a_8313,
        0x97e8_3ccc_d117_228f,
        0xa35b_aeca_b2dc_29ee,
        0x1ce3_93ea_5daa_ce4d,
        0x08f2_220f_b0fb_66eb,
    ]),
    Fp([
        0xb2f6_6aad_4ce5_d646,
        0x5842_a06b_fc49_7cec,
        0xcf48_95d4_2599_d394,
        0xc11b_9cba_40a8_e8d0,
        0x2e38_13cb_e5a0_de89,
        0x110e_efda_8884_7faf,
    ]),
);

const FROB_C2: Fp2 = Fp2::new(
    Fp::ZERO,
    Fp([
        0xcd03_c9e4_8671_f071,
        0x5dab_2246_1fcd_a5d2,
        0x5870_42af_d385_1b95,
        0x8eb6_0ebe_01ba_cb9e,
        0x03f9_7d6e_83d0_50d2,
        0x18f0_2065_5463_8741,
    ]),
);

const FROB_C3: Fp2 = Fp2::new(
    Fp([
        0x7bcf_a7a2_5aa3_0fda,
        0xdc17_dec1_2a92_7e7c,
        0x2f08_8dd8_6b4e_bef1,
        0xd1ca_2087_da74_d4a7,
        0x2da2_5966_96ce_bc1d,
        0x0e2b_7eed_bbfd_87d2,
    ]),
    Fp([
        0x7bcf_a7a2_5aa3_0fda,
        0xdc17_dec1_2a92_7e7c,
        0x2f08_8dd8_6b4e_bef1,
        0xd1ca_2087_da74_d4a7,
        0x2da2_5966_96ce_bc1d,
        0x0e2b_7eed_bbfd_87d2,
    ]),
);

const FROB_C4: Fp2 = Fp2::new(
    Fp([
        0x890d_c9e4_8675_45c3,
        0x2af3_2253_3285_a5d5,
        0x5088_0866_309b_7e2c,
        0xa20d_1b8c_7e88_1024,
        0x14e4_f04f_e2db_9068,
        0x14e5_6d3f_1564_853a,
    ]),
    Fp::ZERO,
);

const FROB_C5: Fp2 = Fp2::new(
    Fp([
        0x82d8_3cf5_0dbc_e43f,
        0xa281_3e53_df9d_018f,
        0xc6f0_caa5_3c65_e181,
        0x7525_cf52_8d50_fe95,
        0x4a85_ed50_f479_8a6b,
        0x171d_a0fd_6cf8_eebd,
    ]),
    Fp([
        0x3726_c30a_f242_c66c,
        0x7c2a_c1aa_d1b6_fe70,
        0xa040_07fb_ba4b_14a2,
        0xef51_7c32_6634_1429,
        0x0095_ba65_4ed2_226b,
        0x02e3_70ec_cc86_f7dd,
    ]),
);

/// Cubic extension `F_{p^6} = F_{p^2}[v] / (v^3 - (1 + u))`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fp6 {
    pub(crate) c0: Fp2,
    pub(crate) c1: Fp2,
    pub(crate) c2: Fp2,
}

impl Fp6 {
    pub(crate) const ZERO: Self = Self {
        c0: Fp2::ZERO,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };
    pub(crate) const ONE: Self = Self {
        c0: Fp2::ONE,
        c1: Fp2::ZERO,
        c2: Fp2::ZERO,
    };

    #[inline]
    pub(crate) const fn new(c0: Fp2, c1: Fp2, c2: Fp2) -> Self {
        Self { c0, c1, c2 }
    }

    #[inline]
    pub(crate) fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.add(rhs.c0),
            c1: self.c1.add(rhs.c1),
            c2: self.c2.add(rhs.c2),
        }
    }

    #[inline]
    pub(crate) fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.sub(rhs.c0),
            c1: self.c1.sub(rhs.c1),
            c2: self.c2.sub(rhs.c2),
        }
    }

    #[inline]
    pub(crate) fn neg(self) -> Self {
        Self {
            c0: self.c0.neg(),
            c1: self.c1.neg(),
            c2: self.c2.neg(),
        }
    }

    /// Multiply by `v` in `F_{p^6}`: `(c0, c1, c2) * v = (c2 * (1 + u), c0, c1)`.
    #[inline]
    pub(crate) fn mul_by_nonresidue(self) -> Self {
        Self {
            c0: self.c2.mul_by_nonresidue(),
            c1: self.c0,
            c2: self.c1,
        }
    }

    /// Karatsuba multiplication in `F_{p^6}` (6 `F_{p^2}` multiplications).
    pub(crate) fn mul(self, rhs: Self) -> Self {
        let aa = self.c0.mul(rhs.c0);
        let bb = self.c1.mul(rhs.c1);
        let cc = self.c2.mul(rhs.c2);

        let c0 = self
            .c1
            .add(self.c2)
            .mul(rhs.c1.add(rhs.c2))
            .sub(bb)
            .sub(cc)
            .mul_by_nonresidue()
            .add(aa);
        let c1 = self
            .c0
            .add(self.c1)
            .mul(rhs.c0.add(rhs.c1))
            .sub(aa)
            .sub(bb)
            .add(cc.mul_by_nonresidue());
        let c2 = self
            .c0
            .add(self.c2)
            .mul(rhs.c0.add(rhs.c2))
            .sub(aa)
            .sub(cc)
            .add(bb);
        Self { c0, c1, c2 }
    }

    /// Chung-Hasan SQR2 squaring in `F_{p^6}` (2 `Fp2` squares + 3 `Fp2` muls).
    pub(crate) fn square(self) -> Self {
        let s0 = self.c0.square();
        let ab = self.c0.mul(self.c1);
        let s1 = ab.double();
        let s2 = self.c0.sub(self.c1).add(self.c2).square();
        let bc = self.c1.mul(self.c2);
        let s3 = bc.double();
        let s4 = self.c2.square();

        let c0 = s3.mul_by_nonresidue().add(s0);
        let c1 = s4.mul_by_nonresidue().add(s1);
        let c2 = s1.add(s2).add(s3).sub(s0).sub(s4);
        Self { c0, c1, c2 }
    }

    /// Sparse multiplication by `b0 + b1 * v`.
    pub(crate) fn mul_by_01(self, b0: Fp2, b1: Fp2) -> Self {
        let aa = self.c0.mul(b0);
        let bb = self.c1.mul(b1);
        let c0 = self.c2.mul(b1).mul_by_nonresidue().add(aa);
        let c1 = self.c0.add(self.c1).mul(b0.add(b1)).sub(aa).sub(bb);
        let c2 = self.c2.mul(b0).add(bb);
        Self { c0, c1, c2 }
    }

    /// Sparse multiplication by `b1 * v`.
    #[inline]
    pub(crate) fn mul_by_1(self, b1: Fp2) -> Self {
        Self {
            c0: self.c2.mul(b1).mul_by_nonresidue(),
            c1: self.c0.mul(b1),
            c2: self.c1.mul(b1),
        }
    }

    /// Multiplicative inverse in `F_{p^6}`, returning `None` for zero.
    pub(crate) fn invert(self) -> Option<Self> {
        let c0 = self.c0.square().sub(self.c1.mul(self.c2).mul_by_nonresidue());
        let c1 = self.c2.square().mul_by_nonresidue().sub(self.c0.mul(self.c1));
        let c2 = self.c1.square().sub(self.c0.mul(self.c2));
        let norm = self
            .c0
            .mul(c0)
            .add(self.c2.mul(c1).add(self.c1.mul(c2)).mul_by_nonresidue());
        let inv_norm = norm.invert()?;
        Some(Self {
            c0: c0.mul(inv_norm),
            c1: c1.mul(inv_norm),
            c2: c2.mul(inv_norm),
        })
    }
}

/// Quadratic extension `F_{p^12} = F_{p^6}[w] / (w^2 - v)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Fp12 {
    pub(crate) c0: Fp6,
    pub(crate) c1: Fp6,
}

impl Fp12 {
    pub(crate) const ONE: Self = Self {
        c0: Fp6::ONE,
        c1: Fp6::ZERO,
    };

    #[inline]
    pub(crate) fn conjugate(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg(),
        }
    }

    /// Karatsuba multiplication in `F_{p^12}` (3 `F_{p^6}` multiplications).
    pub(crate) fn mul(self, rhs: Self) -> Self {
        let aa = self.c0.mul(rhs.c0);
        let bb = self.c1.mul(rhs.c1);
        let c0 = aa.add(bb.mul_by_nonresidue());
        let c1 = self
            .c0
            .add(self.c1)
            .mul(rhs.c0.add(rhs.c1))
            .sub(aa)
            .sub(bb);
        Self { c0, c1 }
    }

    /// Complex squaring in `F_{p^12}` (2 `F_{p^6}` multiplications).
    pub(crate) fn square(self) -> Self {
        let ab = self.c0.mul(self.c1);
        let c0 = self
            .c0
            .add(self.c1)
            .mul(self.c0.add(self.c1.mul_by_nonresidue()))
            .sub(ab)
            .sub(ab.mul_by_nonresidue());
        let c1 = ab.add(ab);
        Self { c0, c1 }
    }

    /// Sparse multiplication by a D-type twist line `(l0 + l1 * v) + (l4 * v) * w`.
    pub(crate) fn mul_by_014(self, l0: Fp2, l1: Fp2, l4: Fp2) -> Self {
        let aa = self.c0.mul_by_01(l0, l1);
        let bb = self.c1.mul_by_1(l4);
        let c0 = aa.add(bb.mul_by_nonresidue());
        let c1 = self
            .c0
            .add(self.c1)
            .mul_by_01(l0, l1.add(l4))
            .sub(aa)
            .sub(bb);
        Self { c0, c1 }
    }

    /// Granger-Scott (2010) cyclotomic squaring (6 `F_{p^2}` squarings) for elements in
    /// `G_{\phi_6}(F_{p^2})`.
    pub(crate) fn cyclotomic_square(self) -> Self {
        #[inline]
        fn fp4_square(a: Fp2, b: Fp2) -> (Fp2, Fp2) {
            let t0 = a.square();
            let t1 = b.square();
            let c0 = t0.add(t1.mul_by_nonresidue());
            let c1 = a.add(b).square().sub(t0).sub(t1);
            (c0, c1)
        }

        let (z0, z1, z2) = (self.c0.c0, self.c0.c1, self.c0.c2);
        let (z3, z4, z5) = (self.c1.c0, self.c1.c1, self.c1.c2);

        let (t00, t01) = fp4_square(z0, z4);
        let (t10, t11) = fp4_square(z3, z2);
        let (t20, t21) = fp4_square(z1, z5);
        let t21_nr = t21.mul_by_nonresidue();

        let r0 = t00.sub(z0).double().add(t00);
        let r4 = t01.add(z4).double().add(t01);
        let r1 = t10.sub(z1).double().add(t10);
        let r5 = t11.add(z5).double().add(t11);
        let r2 = t20.sub(z2).double().add(t20);
        let r3 = t21_nr.add(z3).double().add(t21_nr);

        Self {
            c0: Fp6::new(r0, r1, r2),
            c1: Fp6::new(r3, r4, r5),
        }
    }

    /// Multiplicative inverse in `F_{p^12}`, returning `None` for zero.
    pub(crate) fn invert(self) -> Option<Self> {
        let norm = self
            .c0
            .square()
            .sub(self.c1.square().mul_by_nonresidue());
        let inv_norm = norm.invert()?;
        Some(Self {
            c0: self.c0.mul(inv_norm),
            c1: self.c1.neg().mul(inv_norm),
        })
    }

    /// Frobenius endomorphism `f -> f^p`.
    pub(crate) fn frobenius_map_1(self) -> Self {
        Self {
            c0: Fp6::new(
                self.c0.c0.conjugate(),
                self.c0.c1.conjugate().mul(FROB_C2),
                self.c0.c2.conjugate().mul(FROB_C4),
            ),
            c1: Fp6::new(
                self.c1.c0.conjugate().mul(FROB_C1),
                self.c1.c1.conjugate().mul(FROB_C3),
                self.c1.c2.conjugate().mul(FROB_C5),
            ),
        }
    }

    /// Second Frobenius endomorphism `f -> f^{p^2}`.
    #[inline]
    pub(crate) fn frobenius_map_2(self) -> Self {
        self.frobenius_map_1().frobenius_map_1()
    }

    /// Raise a cyclotomic element `self` to the negative BLS12-381 seed `x = -|x|`.
    ///
    /// In the cyclotomic subgroup, `self^{-|x|} = conjugate(self^{|x|})`.
    pub(crate) fn pow_x_cyclotomic(self) -> Self {
        let mut acc = self;
        for bit in (0..63).rev() {
            acc = acc.cyclotomic_square();
            if (BLS12_381_X_ABS >> bit) & 1 != 0 {
                acc = acc.mul(self);
            }
        }
        acc.conjugate()
    }
}

/// Jacobian point on `E2` used internally during the Miller loop.
#[derive(Clone, Copy)]
struct G2Jac {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

/// Zero-inversion Jacobian doubling step on `E2: y^2 = x^3 + 4(1 + u)` (`a = 0`),
/// returning sparse D-type twist line coefficients `(l0, l1, l4)` evaluated at `P`.
fn doubling_step(t: &mut G2Jac, p: &G1Affine) -> (Fp2, Fp2, Fp2) {
    let a = t.x.square();
    let b = t.y.square();
    let c = b.square();
    let d = t.x.add(b).square().sub(a).sub(c).double();
    let e = a.triple();
    let f = e.square();

    let x3 = f.sub(d.double());
    let eight_c = c.double().double().double();
    let y3 = e.mul(d.sub(x3)).sub(eight_c);
    let z3 = t.y.mul(t.z).double();

    let zz = t.z.square();
    let l0 = e.mul(t.x).sub(b.double());
    let l1 = e.mul(zz).mul_by_fp(p.x).neg();
    let l4 = z3.mul(zz).mul_by_fp(p.y);

    t.x = x3;
    t.y = y3;
    t.z = z3;
    (l0, l1, l4)
}

/// Zero-inversion Jacobian mixed-addition step `T += Q` on `E2`, returning sparse
/// D-type twist line coefficients `(l0, l1, l4)` evaluated at `P`.
fn addition_step(t: &mut G2Jac, q: &G2Affine, p: &G1Affine) -> (Fp2, Fp2, Fp2) {
    let z1z1 = t.z.square();
    let u2 = q.x.mul(z1z1);
    let s2 = q.y.mul(t.z).mul(z1z1);
    let h = u2.sub(t.x);
    let r = s2.sub(t.y);

    let hh = h.square();
    let hhh = h.mul(hh);
    let v = t.x.mul(hh);

    let x3 = r.square().sub(hhh).sub(v.double());
    let y3 = r.mul(v.sub(x3)).sub(t.y.mul(hhh));
    let z3 = t.z.mul(h);

    let l0 = r.mul(q.x).sub(z3.mul(q.y));
    let l1 = r.mul_by_fp(p.x).neg();
    let l4 = z3.mul_by_fp(p.y);

    t.x = x3;
    t.y = y3;
    t.z = z3;
    (l0, l1, l4)
}

/// Multi-pair optimal Ate Miller loop over non-infinity pairs `(P_i, Q_i) in G1[r] x G2[r]`.
///
/// Accounts for `x = -0xd201_0000_0001_0000 < 0` via final `Fp12` conjugation.
pub(crate) fn miller_loop(pairs: &[(G1Affine, G2Affine)]) -> Fp12 {
    let active: Vec<(G1Affine, G2Affine)> = pairs
        .iter()
        .copied()
        .filter(|(p, q)| !p.infinity && !q.infinity)
        .collect();
    if active.is_empty() {
        return Fp12::ONE;
    }

    let mut ts: Vec<G2Jac> = active
        .iter()
        .map(|(_, q)| G2Jac {
            x: q.x,
            y: q.y,
            z: Fp2::ONE,
        })
        .collect();

    let mut f = Fp12::ONE;
    for bit in (0..63).rev() {
        f = f.square();
        for (t, (p, _)) in ts.iter_mut().zip(active.iter()) {
            let (l0, l1, l4) = doubling_step(t, p);
            f = f.mul_by_014(l0, l1, l4);
        }
        if (BLS12_381_X_ABS >> bit) & 1 != 0 {
            for (t, (p, q)) in ts.iter_mut().zip(active.iter()) {
                let (l0, l1, l4) = addition_step(t, q, p);
                f = f.mul_by_014(l0, l1, l4);
            }
        }
    }
    f.conjugate()
}

/// Final exponentiation `f^{(p^12 - 1) * 3 / r}` via the easy part `(p^6 - 1)(p^2 + 1)`
/// and Hayashida-Hayasaka-Teruya (2020) hard part `(x - 1)^2 (x + p) (x^2 + p^2 - 1) + 3`.
///
/// Since `gcd(3, r) = 1`, `final_exponentiation(f) == 1` iff `f^{(p^12 - 1) / r} == 1`.
pub(crate) fn final_exponentiation(f: Fp12) -> Fp12 {
    // Easy part: f1 = f^{p^6 - 1}, f2 = f1^{p^2 + 1} in G_{\phi_6}(F_{p^2}).
    let Some(f_inv) = f.invert() else {
        return Fp12::ONE;
    };
    let f1 = f.conjugate().mul(f_inv);
    let f = f1.frobenius_map_2().mul(f1);

    // Hard part (HHT 2020): (x - 1)^2 * (x + p) * (x^2 + p^2 - 1) + 3.
    let y0 = f.pow_x_cyclotomic().mul(f.conjugate());
    let y1 = y0.pow_x_cyclotomic().mul(y0.conjugate());
    let y2 = y1.pow_x_cyclotomic().mul(y1.frobenius_map_1());
    let y2_x2 = y2.pow_x_cyclotomic().pow_x_cyclotomic();
    let y3 = y2_x2.mul(y2.frobenius_map_2()).mul(y2.conjugate());
    let f3 = f.cyclotomic_square().mul(f);
    y3.mul(f3)
}

/// Evaluate `prod_i e(P_i, Q_i) == 1` for pre-validated `G1[r] x G2[r]` pairs.
pub(crate) fn pairing_check(pairs: &[(G1Affine, G2Affine)]) -> bool {
    let active_any = pairs.iter().any(|(p, q)| !p.infinity && !q.infinity);
    if !active_any {
        return true;
    }
    final_exponentiation(miller_loop(pairs)) == Fp12::ONE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bls12_381::curve::{g1_msm, g2_msm};

    fn scalar_u64(v: u64) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[24..32].copy_from_slice(&v.to_be_bytes());
        s
    }

    #[test]
    fn fp6_fp12_frobenius_sparse_and_cyclotomic_axioms() {
        let a = Fp12 {
            c0: Fp6::new(
                Fp2::new(Fp::from_u64(3), Fp::from_u64(5)),
                Fp2::new(Fp::from_u64(7), Fp::from_u64(11)),
                Fp2::new(Fp::from_u64(13), Fp::from_u64(17)),
            ),
            c1: Fp6::new(
                Fp2::new(Fp::from_u64(19), Fp::from_u64(23)),
                Fp2::new(Fp::from_u64(29), Fp::from_u64(31)),
                Fp2::new(Fp::from_u64(37), Fp::from_u64(41)),
            ),
        };
        assert_eq!(a.mul(a.invert().unwrap()), Fp12::ONE);
        assert_eq!(a.square(), a.mul(a));
        assert_eq!(a.c0.square(), a.c0.mul(a.c0));

        // Frobenius order 12: frob^12(a) == a, frob^6(a) == conjugate(a).
        let mut f = a;
        for _ in 0..6 {
            f = f.frobenius_map_1();
        }
        assert_eq!(f, a.conjugate());
        for _ in 0..6 {
            f = f.frobenius_map_1();
        }
        assert_eq!(f, a);

        // Sparse mul_by_014 == dense mul.
        let l0 = Fp2::new(Fp::from_u64(43), Fp::from_u64(47));
        let l1 = Fp2::new(Fp::from_u64(53), Fp::from_u64(59));
        let l4 = Fp2::new(Fp::from_u64(61), Fp::from_u64(67));
        let dense_line = Fp12 {
            c0: Fp6::new(l0, l1, Fp2::ZERO),
            c1: Fp6::new(Fp2::ZERO, l4, Fp2::ZERO),
        };
        assert_eq!(a.mul_by_014(l0, l1, l4), a.mul(dense_line));

        // Granger-Scott cyclotomic squaring == standard squaring on G_{\phi_6}(F_{p^2}).
        let t0 = a.conjugate().mul(a.invert().unwrap());
        let cyc = t0.frobenius_map_2().mul(t0);
        assert_eq!(cyc.cyclotomic_square(), cyc.square());
    }

    #[test]
    fn pairing_non_degeneracy_and_bilinearity() {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();
        assert!(!pairing_check(&[(g1, g2)]));

        let p7 = g1_msm(&[g1], &[scalar_u64(7)]).to_affine();
        let q13 = g2_msm(&[g2], &[scalar_u64(13)]).to_affine();
        let p91 = g1_msm(&[g1], &[scalar_u64(91)]).to_affine();
        let neg_p91 = G1Affine::new(p91.x, p91.y.neg());

        assert!(pairing_check(&[(p7, q13), (neg_p91, g2)]));
        assert!(pairing_check(&[(g1, g2), (g1, g2.neg())]));
        assert!(!pairing_check(&[(p7, q13), (p91, g2)]));
    }
}
