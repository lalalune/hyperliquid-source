//! Global scheduled observer initialization on the normal return path.
//! T carries only the constructor result of interest to the caller.
//! The first two words admit an Option<f64> interpretation on this build.
//! Neither its source type nor the meaning of the 3.0 setting is known.

#[repr(C)]
pub struct Observer<T> {
    pub setting: Option<f64>,
    pub body: T,
}

#[repr(C)]
pub struct Cell<T> {
    pub state: u8,
    pub observer: Observer<T>,
}

/// Constructor boundary shared by the value projection and the layout probe.
#[inline]
pub fn initialize<T>(construct: impl FnOnce(bool, &'static str, f64) -> Observer<T>) -> Cell<T> {
    let mut observer = construct(true, "tokio_spawn_forever_scheduled", 0.1);
    observer.setting = Some(3.0);
    Cell { state: 0, observer }
}

/// Project the preserved product at cell +0x220 into the body field.
/// This compact representation is not a native memory image.
pub fn projected_cell(index: usize) -> Option<Cell<u64>> {
    let factor = f64::from_bits(super::factor_bits(index)?);
    Some(initialize(|_, _, initial| Observer {
        setting: None,
        body: super::scaled_product(initial, factor),
    }))
}
