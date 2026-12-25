use super::*;
use epochs::Ordered;
#[derive(Serialize)]
pub struct SubAccount {
    #[serde(rename = "n")] name: String,
    #[serde(rename = "s")] sub_account_user: Account,
    #[serde(rename = "m")] master: Account,
}
#[derive(Serialize)]
pub struct Tot { a: u64, b: Account, c: u64 }
#[derive(Serialize)]
pub struct SubAccountTracker { user_to_sub_accounts: SeqMap<Vec<SubAccount>>, sub_account_to_master: SeqMap<Account> }
#[derive(Serialize)]
pub struct T2 { tots: SeqMap<Tot>, o: Ordered<Account, Tot>, p: Ordered<u64, Tot> }
#[derive(Serialize)]
pub struct T3 { user_to_sub_accounts: SeqMap<Vec<SubAccount>>, tots: SeqMap<Tot>, o: Ordered<Account, Tot>, p: Ordered<u64, Tot> }
#[inline(never)] fn s1(g: &SubAccountTracker, p: &str) -> anyhow::Result<()> { fu::write_value(g, p) }
#[inline(never)] fn s2(g: &T2, p: &str) -> anyhow::Result<()> { fu::write_value(g, p) }
#[inline(never)] fn s3(g: &T3, p: &str) -> anyhow::Result<()> { fu::write_value(g, p) }
pub fn run() { black_box(grow8 as fn(&mut _, _)); black_box(grow32 as fn(&mut _, _)); black_box(s1 as fn(&_, &str) -> _); black_box(s2 as fn(&_, &str) -> _); black_box(s3 as fn(&_, &str) -> _); }
/// Users of vector growth for elements of another size, as any crate of this kind has.
#[inline(never)] fn grow8(v: &mut Vec<u64>, x: u64) { v.push(x); v.extend_from_slice(&[x, x + 1]); }
#[inline(never)] fn grow32(v: &mut Vec<[u8; 32]>, x: [u8; 32]) { v.push(x); v.extend_from_slice(&[x, x]); }
