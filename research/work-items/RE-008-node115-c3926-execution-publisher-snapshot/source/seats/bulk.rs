//! Scaffolding: size only. rustc splits a crate into units by the size of its modules; in #115 this function, the hybrid map
//! and the tree code are in three units. These modules make the model split the same way. Nothing here is used or linked.
macro_rules! steps {
    ($($name:ident)*) => { $(
        pub fn $name(x: &mut [u64]) {
            x[0] = x[1].wrapping_mul(3) ^ x[2]; x[1] = x[2].wrapping_mul(4) ^ x[3];
            x[2] = x[3].wrapping_mul(5) ^ x[4]; x[3] = x[4].wrapping_mul(6) ^ x[5];
            x[4] = x[5].wrapping_mul(7) ^ x[6]; x[5] = x[6].wrapping_mul(8) ^ x[7];
            x[6] = x[7].wrapping_mul(9) ^ x[8]; x[7] = x[8].wrapping_mul(10) ^ x[9];
            x[8] = x[9].wrapping_mul(11) ^ x[10]; x[9] = x[10].wrapping_mul(12) ^ x[11];
            x[10] = x[11].wrapping_mul(13) ^ x[12]; x[11] = x[12].wrapping_mul(14) ^ x[13];
            x[12] = x[13].wrapping_mul(15) ^ x[14]; x[13] = x[14].wrapping_mul(16) ^ x[15];
            x[14] = x[15].wrapping_mul(17) ^ x[16]; x[15] = x[16].wrapping_mul(18) ^ x[17];
            x[16] = x[17].wrapping_mul(19) ^ x[18]; x[17] = x[18].wrapping_mul(20) ^ x[19];
            x[18] = x[19].wrapping_mul(21) ^ x[20]; x[19] = x[20].wrapping_mul(22) ^ x[21];
        }
    )* };
}
pub(crate) use steps;
