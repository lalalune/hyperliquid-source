#![forbid(unsafe_code)]

use node115_alt_trading_action_serialize::unvalidated::UnvalidatedCollection;
use node115_alt_trading_action_serialize::{
    deploy::hip3_deploy::Hip3SubDeployerActionVariant, vote_global::User,
};
use serde::Serialize;
use std::collections::VecDeque;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
#[serde(tag = "type")]
enum Action {
    PerpDeploy(PerpDeploy),
}

struct AltCollection(Vec<SetSubDeployerInput>);

impl Serialize for AltCollection {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = black_box(
            Hip3SubDeployerActionVariant::serialize::<S>
                as fn(&Hip3SubDeployerActionVariant, S) -> Result<S::Ok, S::Error>,
        );
        let _ = black_box(
            S::serialize_newtype_struct::<[u8; 20]>
                as fn(S, &'static str, &[u8; 20]) -> Result<S::Ok, S::Error>,
        );
        let f = black_box(
            S::serialize_newtype_struct::<Vec<SetSubDeployerInput>>
                as fn(S, &'static str, &Vec<SetSubDeployerInput>) -> Result<S::Ok, S::Error>,
        );
        f(s, "UnvalidatedCollection", &self.0)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum PerpDeploy {
    SetSubDeployers {
        sub_deployers: UnvalidatedCollection<Vec<SetSubDeployerInput>>,
    },
    Alt {
        alt: AltCollection,
    },
}

#[repr(C)]
struct SetSubDeployerInput {
    allowed: bool,
    variant: Hip3SubDeployerActionVariant,
    user: User,
}

impl Serialize for SetSubDeployerInput {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = s.serialize_struct("SetSubDeployerInput", 3)?;
        state.serialize_field("variant", &self.variant)?;
        state.serialize_field("user", &self.user)?;
        state.serialize_field("allowed", &self.allowed)?;
        state.end()
    }
}

struct Pad<const N: usize>([u8; N]);

macro_rules! touch_deques {
    ($($n:literal),* $(,)?) => {
        $(
            black_box((
                VecDeque::<Pad<$n>>::try_reserve as fn(&mut _, _) -> _,
                VecDeque::<Pad<$n>>::try_reserve_exact as fn(&mut _, _) -> _,
                VecDeque::<Pad<$n>>::reserve as fn(&mut _, _),
                VecDeque::<Pad<$n>>::reserve_exact as fn(&mut _, _),
                VecDeque::<Pad<$n>>::shrink_to_fit as fn(&mut _),
                VecDeque::<Pad<$n>>::push_back as fn(&mut _, Pad<$n>),
            ));
        )*
    };
}

fn main() {
    black_box(rmp_serde::to_vec::<Action> as fn(&Action) -> _);
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    black_box(serde_json::to_vec::<User> as fn(&User) -> _);
    black_box(serde_json::to_vec_pretty::<User> as fn(&User) -> _);
    black_box(rmp_serde::to_vec::<User> as fn(&User) -> _);
    black_box(rmp_serde::to_vec_named::<User> as fn(&User) -> _);
    touch_deques!(
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
        49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71,
        72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94,
        95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113,
        114, 115, 116, 117, 118, 119, 120,
    );
}
