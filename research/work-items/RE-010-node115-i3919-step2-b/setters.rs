// MIT. Node #115, #3919. Book and Excess come from the existing setter probe.
// This models the observed return carrier, including the successful tag.
// Width supplies size and alignment only. The code never constructs it.
#[repr(u16)]
pub enum DescriptionResult {
    UnknownId = 0x155,
    TooLong(Excess) = 0x158,
    Width([u128; 6]) = 0x1a1,
    Accepted = 0x1a2,
}

const _: () = {
    assert!(size_of::<DescriptionResult>() == 112);
    assert!(align_of::<DescriptionResult>() == 16);
};

const MAX_TEXT: usize = 3000;

// Following the owned pair guard, carry only the byte count on failure.
// The failed String is released here, before constructing the outer result.
#[repr(u8)]
enum Checked {
    Valid(String),
    Invalid(usize),
}

fn checked_text(text: String) -> Checked {
    if text.len() > MAX_TEXT {
        return Checked::Invalid(text.len());
    }
    Checked::Valid(text)
}

// Keep the three scalar moves of the prior model.
#[inline]
fn take_text(text: String) -> String {
    let (ptr, len, capacity) = text.into_raw_parts();
    // SAFETY: The same allocation, length and capacity are transferred once,
    // unchanged. The consumed String no longer owns the allocation.
    unsafe { String::from_raw_parts(ptr, len, capacity) }
}

#[unsafe(no_mangle)]
pub fn set_question_description(book: &mut Book, id: u64, text: String) -> DescriptionResult {
    let Some(question) = book.questions.get_mut(&id) else {
        return DescriptionResult::UnknownId;
    };
    let text = match checked_text(text) {
        Checked::Valid(s) => s,
        Checked::Invalid(len) => {
            return DescriptionResult::TooLong(Excess(MaybeUninit::uninit(), len));
        }
    };
    question.description = take_text(text);
    DescriptionResult::Accepted
}

#[unsafe(no_mangle)]
pub fn set_outcome_description(book: &mut Book, id: u64, text: String) -> DescriptionResult {
    let Some(outcome) = book.outcomes.get_mut(&id) else {
        return DescriptionResult::UnknownId;
    };
    let text = match checked_text(text) {
        Checked::Valid(s) => s,
        Checked::Invalid(len) => {
            return DescriptionResult::TooLong(Excess(MaybeUninit::uninit(), len));
        }
    };
    outcome.description = take_text(text);
    DescriptionResult::Accepted
}
