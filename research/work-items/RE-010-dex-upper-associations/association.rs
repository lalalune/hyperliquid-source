use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
/// Sorted association stored as a ring while small and as a tree afterwards.
pub enum Assoc<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: PartialEq, V: PartialEq> PartialEq for Assoc<K, V> {
    #[inline(never)]
    fn eq(&self, o: &Self) -> bool {
        self.iter().size_hint().0 == o.iter().size_hint().0 && self.iter().eq(o.iter())
    }
}
impl<K, V> Default for Assoc<K, V> {
    fn default() -> Self {
        Assoc::Ring(VecDeque::new())
    }
}
/// The ring variant is declared first: the target's loops test for the end in each arm only in this order.
pub enum AssocIter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for AssocIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            AssocIter::Tree(t) => t.next(),
            AssocIter::Ring(r) => {
                let (k, v) = r.next()?;
                Some((k, v))
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            AssocIter::Tree(t) => t.size_hint(),
            AssocIter::Ring(r) => r.size_hint(),
        }
    }
}
impl<K, V> Assoc<K, V> {
    #[inline]
    pub fn iter(&self) -> AssocIter<'_, K, V> {
        match self {
            Assoc::Tree(t) => AssocIter::Tree(t.iter()),
            Assoc::Ring(r) => AssocIter::Ring(r.iter()),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for Assoc<K, V> {
    /// The iterator passes through one optional slot before the loop takes it.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut it = Some(self.iter());
        s.collect_seq(it.take().unwrap())
    }
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum StarAction {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Hip3DeployAction {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Hip3Star(StarAction),
}

#[inline(never)]
fn pin<T: Serialize, S: Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as Serialize>::serialize::<S>;
    core::hint::black_box(f);
}
/// Names the private writer type behind `rmp_serde::to_vec`.
struct Probe<T>(std::marker::PhantomData<T>);
impl<T: Serialize> Serialize for Probe<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        pin::<T, S>();
        s.serialize_unit()
    }
}
#[inline(never)]
fn both<T: Serialize>() {
    let _ = core::hint::black_box(rmp_serde::to_vec(&Probe::<T>(std::marker::PhantomData)));
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&Probe::<T>(
        std::marker::PhantomData,
    )));
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    pin::<T, &mut rmp_serde::Serializer<Vec<u8>>>();
    pin::<T, &mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
    pin::<T, &mut rmp_serde::Serializer<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin::<T, &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter<'_>>>();
    pin::<T, &mut serde_json::Serializer<&mut Vec<u8>>>();
}
#[derive(Serialize)]
pub struct User([u8; 20]);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OutcomeAction {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}
pub fn exercise_all(_: &[u8]) {
    rmp_serde::encode::pin_array_len::<&mut rmp_serde::encode::FallibleWriter>();
    both::<Hip3DeployAction>();
    both::<Assoc<Hip3DeployAction, std::collections::BTreeSet<User>>>();
    both::<OutcomeAction>();
    both::<Assoc<OutcomeAction, std::collections::BTreeSet<User>>>();
    both::<std::collections::BTreeSet<User>>();
}
