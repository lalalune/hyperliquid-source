// Checked arithmetic of the amounts, `l1/src/qtys/mod.rs`. Each operation of a type comes from one macro call, so all
// its uses report one place: the line and column of the call. The lines are the ones that node #115 records. The file is
// included where the harness had these functions, so that they stay in the same module (and codegen unit).
macro_rules! add {
    ($name:ident, $t:ty) => {
        #[allow(dead_code)]
        VIS fn $name(a: $t, b: $t) -> $t {
            match a.checked_add(b) {
                Some(sum) => sum,
                None => {
                    report(0, std::panic::Location::caller());
                    a.saturating_add(b)
                }
            }
        }
    };
}

macro_rules! convert {
    ($signed:ident, $unsigned:ident) => {
        #[allow(dead_code)]
        VIS fn $signed<T>(x: T) -> i64
        where
            i64: TryFrom<T>,
            <i64 as TryFrom<T>>::Error: std::fmt::Debug,
        {
            i64::try_from(x).unwrap()
        }
        #[allow(dead_code)]
        VIS fn $unsigned(x: i64) -> u64 {
            u64::try_from(x).unwrap()
        }
    };
}

//@833
add!(ntl_add, u64);
add!(ntli_add, i64);
add!(spot_ntl_add, u64);
//@847
convert!(to_ntli, to_ntl);
