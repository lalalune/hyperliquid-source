#[derive(Serialize)]
pub struct Misc {
    #[serde(serialize_with = "duration")]
    apw: Duration,
    ape: bool,
    tse: bool,
    mts: u64,
    nts: u64,
    uts: L1Map<User, u64>,
    scri: bool,
}
// Two parents keep the msc field out of line.
#[derive(Serialize)]
pub struct Parent0 {
    t0: u64,
    msc: Misc,
    f0: bool,
}
#[inline(never)]
fn save_m0(g: &Parent0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[derive(Serialize)]
pub struct Parent1 {
    t1: u64,
    msc: Misc,
    f1: bool,
}
#[inline(never)]
fn save_m1(g: &Parent1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
pub struct Duration(f64);
#[inline(never)]
fn duration<S: Serializer>(v: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(v.0)
}
// Additional bool keys prevent specialization on scri.
#[derive(Serialize)]
pub struct Long0 {
    other0_0: bool,
    other0_1: bool,
    other0_2: bool,
    other0_3: bool,
    other0_4: bool,
    other0_5: bool,
    other0_6: bool,
    other0_7: bool,
    other0_8: bool,
    other0_9: bool,
    other0_10: bool,
    other0_11: bool,
    other0_12: bool,
    other0_13: bool,
    active: bool,
}
#[inline(never)]
fn long0(g: &Long0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
