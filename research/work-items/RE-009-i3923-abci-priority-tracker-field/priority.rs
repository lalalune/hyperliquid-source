#[derive(Serialize)]
pub struct GossipPriorityGasAuctions(Vec<[u64; 10]>);

#[derive(Serialize)]
pub struct GossipPriorityParams {
    gm: u64,
}

#[derive(Serialize)]
pub struct PriorityRateDelayParams {
    d: Duration,
    #[serde(rename = "D")]
    upper: Duration,
    r: f64,
    b: Option<f64>,
    a: bool,
    #[serde(rename = "A")]
    amount: Option<f64>,
}
#[derive(Serialize)]
pub struct PriorityTracker {
    gpa: Option<GossipPriorityGasAuctions>,
    gpc: GossipPriorityParams,
    pgp: Paid,
    prp: PriorityRateDelayParams,
    mdb: Wei,
}
pub struct Paid(Vec<([u8; 20], [u64; 4])>, [u64; 6]);
impl<'a> IntoIterator for &'a Paid {
    type Item = &'a ([u8; 20], [u64; 4]);
    type IntoIter = std::slice::Iter<'a, ([u8; 20], [u64; 4])>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
impl Serialize for Paid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}
#[derive(Serialize)]
pub struct Exchange {
    partial_liquidation_cooldown: Option<f64>,
    pt: PriorityTracker,
}
#[inline(never)]
fn save_exchange(g: &Exchange, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}

use fu::{Duration, Wei};
#[derive(Serialize)]
pub struct Exchange0 {
    field0: Option<f64>,
    other0: u64,
    pt: PriorityTracker,
}
#[inline(never)]
fn save_exchange0(g: &Exchange0, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
#[derive(Serialize)]
pub struct Exchange1 {
    field1: Option<f64>,
    other1: u64,
    pt: PriorityTracker,
}
#[inline(never)]
fn save_exchange1(g: &Exchange1, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
fn keep_priority_writers() {
    black_box(save_exchange0 as fn(&Exchange0, &str) -> anyhow::Result<()>);
    black_box(save_exchange1 as fn(&Exchange1, &str) -> anyhow::Result<()>);
    black_box(save_exchange as fn(&Exchange, &str) -> anyhow::Result<()>);
}
