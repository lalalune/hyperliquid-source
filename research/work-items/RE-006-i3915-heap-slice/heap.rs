// Serde visits these fields in wire order. The probe checks the Rust field layout.
#[derive(Serialize)]
pub struct RunningSlice {
    pub next_slice_time: Time,
    pub user: Address,
    pub twap_id: TwapId,
}

#[derive(Serialize)]
pub struct TwapId(pub u64);
