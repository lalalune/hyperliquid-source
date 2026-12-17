#![forbid(unsafe_code)]
//! Stand-in for the crate that owns the two queries and their reply types.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;

pub type BoxFuture<'a, R> = Pin<Box<dyn Future<Output = R> + Send + 'a>>;

#[derive(Default)]
pub struct Profile {
    pub a: String,
    pub b: String,
    pub c: String,
    pub d: String,
    pub e: String,
    pub note: Option<String>,
    pub words: [u64; 2],
}

#[derive(Default)]
pub struct Body {
    pub profile: Profile,
    pub name: String,
    pub value: f64,
}

#[derive(Default)]
pub struct Detail {
    pub key: Option<u64>,
    pub name: String,
    pub title: String,
}

pub struct Combined {
    pub detail: Option<Detail>,
    pub profile: Profile,
    pub name: String,
    pub value: f64,
}

impl Combined {
    #[inline]
    pub fn new(body: Body, detail: Option<Detail>) -> Self {
        Combined { detail, profile: body.profile, name: body.name, value: body.value }
    }
}

/// Consumes the reply outside the crate that builds it.
#[inline(never)]
pub fn respond(reply: Option<Combined>) -> u64 {
    black_box(&reply);
    reply.map_or(0, |x| x.profile.words[0])
}

/// Outer `None`: no reply. Inner `None`: a reply without a body. The last word is a stamp.
pub type FirstReply = Option<(Option<(Body, Option<u64>)>, u64)>;
pub type SecondReply = (Option<Detail>, Option<u64>);

#[derive(Clone, Copy)]
pub struct Query {
    pub id: u64,
    pub flag: bool,
}

pub struct State {
    pub words: [u64; 41],
}

pub struct Handler {
    pub state: Box<State>,
}

#[inline(never)]
fn answer<R: Default, const N: usize>(state: &State, query: &Query, label: &str) -> R {
    black_box((state, query, label, N));
    if black_box(false) {
        panic!("answer");
    }
    black_box(R::default())
}

macro_rules! methods {
    ($($outer:ident $inner:ident => $reply:ty, $id:literal;)*) => { impl Handler { $(
        #[inline(never)]
        fn $inner<'a>(&'a self, query: Query, label: &'a str) -> BoxFuture<'a, $reply> {
            Box::pin(async move {
                let (query, label) = (query, label);
                answer::<_, $id>(&self.state, &query, label)
            })
        }
        #[inline]
        pub fn $outer<'a>(&'a self, query: Query, label: &'a str) -> BoxFuture<'a, $reply> {
            Box::pin(async move {
                let reply = self.$inner(query, label).await;
                reply
            })
        }
    )* } };
}
methods! {
    first load_first => FirstReply, 1;
    second load_second => SecondReply, 2;
}
