#![allow(dead_code)]
use std::any::Any;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Address([u8; 20]);

#[repr(u16)]
pub enum Error {
    First = 0,
    Boxed(Box<dyn Any + Send>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    Pad([u128; 6]) = 0xf1,
    Last = 0x1a1,
}

#[derive(Clone, Copy)]
pub struct RegisterQuestionReq(pub [u64; 6]);

#[derive(Clone, Copy)]
pub struct PreparedQuestion(pub [u64; 15]);

#[derive(Clone, Copy)]
pub struct QuestionPayload(pub [u64; 13]);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AppliedQuestion {
    pub question_id: u64,
    pub payload: QuestionPayload,
}

#[repr(u64)]
pub enum OutcomeUpdate {
    None = 0,
    RegisterQuestion(QuestionPayload, u64) = 0x8000_0000_0000_0001,
    Pad([u64; 18]) = 2,
}

#[repr(u64)]
pub enum LedgerDelta {
    Other = 0,
    Outcome(OutcomeUpdate) = 1,
}

#[repr(C)]
pub struct LedgerEvent {
    pub kind: u64,
    pub delta: LedgerDelta,
}

pub struct StoredEvent {
    pub words: [u64; 3],
}

impl Drop for StoredEvent {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(self.words[0] != black_box(77));
        self.words[1] = black_box(1);
    }
}

#[repr(C)]
pub struct SpotMeta([u64; 11]);

#[repr(C)]
pub struct OutcomeTracker([u64; 16]);

#[repr(C)]
pub struct Exchange<const KIND: u64> {
    pub head: [u64; 16],
    pub spot_meta: SpotMeta,
    pub outcome_tracker: OutcomeTracker,
    pub rest: [u64; 8],
}

unsafe extern "Rust" {
    fn validate_register_question(
        tracker: &OutcomeTracker,
        user: &Address,
        req: RegisterQuestionReq,
        spot_meta: &SpotMeta,
    ) -> Result<PreparedQuestion, Error>;
    fn apply_register_question(
        tracker: &mut OutcomeTracker,
        prepared: PreparedQuestion,
    ) -> AppliedQuestion;
}

#[inline(never)]
fn append_event(events: &mut Vec<StoredEvent>, mut ev: LedgerEvent) {
    black_box(&mut ev);
    assert!(events.len() != black_box(99));
    events.push(StoredEvent { words: [1, 2, 3] });
}

#[inline(never)]
fn publish_vec<const KIND: u64>(mut events: Vec<StoredEvent>, ex: &mut Exchange<KIND>) {
    black_box(&mut events);
    ex.head[0] = black_box((events.len() as u64) ^ KIND);
    assert!(ex.head[0] != black_box(123 ^ KIND));
    black_box((events, ex));
}

#[inline(never)]
fn register_question<const KIND: u64>(
    ex: &mut Exchange<KIND>,
    user: &Address,
    req: &RegisterQuestionReq,
) -> Result<u64, Error> {
    let prepared = unsafe { validate_register_question(&ex.outcome_tracker, user, *req, &ex.spot_meta) }?;
    let AppliedQuestion { question_id, payload } = unsafe { apply_register_question(&mut ex.outcome_tracker, prepared) };
    let mut events = Vec::new();
    append_event(
        &mut events,
        LedgerEvent {
            kind: 0,
            delta: LedgerDelta::Outcome(OutcomeUpdate::RegisterQuestion(payload, question_id)),
        },
    );
    publish_vec(events, ex);
    Ok(question_id)
}

fn main() {
    let mut ex0 = black_box(Exchange::<0> {
        head: [0; 16],
        spot_meta: SpotMeta([0; 11]),
        outcome_tracker: OutcomeTracker([0; 16]),
        rest: [0; 8],
    });
    let mut ex1 = black_box(Exchange::<1> {
        head: [0; 16],
        spot_meta: SpotMeta([0; 11]),
        outcome_tracker: OutcomeTracker([0; 16]),
        rest: [0; 8],
    });
    let user = black_box(Address([0; 20]));
    let req = black_box(RegisterQuestionReq([0; 6]));
    let _ = black_box(register_question(&mut ex0, &user, &req));
    let _ = black_box(register_question(&mut ex1, &user, &req));
}
