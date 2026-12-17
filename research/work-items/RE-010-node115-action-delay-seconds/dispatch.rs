//! Native enum scaffold adapted from RE-010-node115-action-logic-byte-matches.
//! Only the inspected arms have payload interpretations.
#![forbid(unsafe_code)]
use ext::*;
#[repr(u64)]
pub enum Inner134 {
    I00([u64; 32]),
    I01,
    I02,
    I03,
    I04,
    I05,
    I06,
    I07,
    I08,
    I09,
    I0a,
    I0b,
    I0c,
    I0d,
    I0e,
    I0f,
    I10,
    I11,
    I12,
    I13,
    I14,
    I15,
    I16,
    I17,
    I18,
    I19,
    I1a,
    I1b,
    I1c,
    I1d,
    I1e,
    I1f,
    I20,
    I21,
    I22,
    I23,
    I24,
    I25,
    I26,
    I27,
    I28,
    I29,
    I2a,
    I2b,
    I2c,
    I2d,
    I2e,
    I2f,
    I30,
    I31,
    I32,
    I33,
    I34,
    I35,
    I36,
    I37,
    I38,
    I39,
    I3a,
    I3b,
    I3c,
    I3d,
    I3e,
    I3f,
    I40,
    I41,
    I42,
    I43,
    I44,
    I45,
    I46,
    I47,
    I48,
    I49,
    I4a,
    I4b,
    I4c,
    I4d,
    I4e,
    I4f,
    I50,
    I51,
    I52,
    I53,
    I54,
    I55,
    I56,
    I57,
    I58,
    I59,
    I5a,
    I5b,
    I5c,
    I5d,
    I5e,
    I5f,
    I60,
    I61,
    I62,
    I63,
    I64,
    I65,
    I66,
    I67,
    I68,
    I69,
    I6a,
    I6b,
    I6c,
    I6d,
    I6e,
    I6f,
    I70,
    I71,
    I72,
    I73,
    I74,
    I75,
    I76,
    I77,
    I78,
    I79,
    I7a,
    I7b,
    I7c,
    I7d,
    I7e,
    I7f,
    I80,
    I81,
    I82,
    I83,
    I84,
    I85,
}

#[repr(C)]
pub struct WrapperAct {
    pub pad: [u64; 2],
    pub count: usize,
    pub inner: Box<Action>,
}

pub enum Action {
    A86,
    A87,
    A88(BatchModify),
    A89(CancelAction),
    A8a(CancelAction),
    A8b,
    A8c,
    A8d,
    A8e,
    A8f,
    A90,
    A91,
    A92(SingleModifyAction),
    A93,
    A94(Orders),
    A95,
    A96,
    A97,
    A98,
    A99,
    Inner(Inner134),
    A9b,
    A9c,
    A9d,
    A9e,
    A9f,
    Aa0,
    Aa1,
    Aa2,
    Aa3,
    Aa4,
    Aa5,
    Aa6,
    Aa7,
    Aa8,
    Aa9,
    Aaa(Flag55Action),
    Aab,
    Aac,
    Aad,
    Aae,
    Aaf,
    Ab0,
    Ab1,
    Ab2,
    Ab3,
    Ab4,
    Ab5,
    Ab6,
    Ab7,
    Ab8,
    Ab9,
    Aba(WrapperAct),
    Abb,
    Abc,
    Abd,
    Abe,
    Abf,
    Ac0,
    Ac1,
    Ac2,
    Ac3,
    Ac4,
    Ac5,
    Ac6,
    Ac7,
    Ac8,
    Ac9,
    Aca,
    Acb,
    Acc,
    Acd,
    Ace,
    Acf,
    Ad0,
    Ad1,
    Ad2,
    Ad3,
    Ad4,
    Ad5,
    Ad6,
    Ad7,
    Ad8,
    Ad9,
    Ada,
    Adb,
    Adc,
    Add,
    Ade,
    Adf,
    Ae0,
    Ae1,
}

#[inline(never)]
pub fn is_cancel(a: &Action) -> bool {
    match a {
        Action::Aba(w) => is_cancel(&w.inner),
        Action::A89(_) | Action::A8a(_) => true,
        Action::A86
        | Action::A87
        | Action::A88(_)
        | Action::A8b
        | Action::A8c
        | Action::A8d
        | Action::A8e
        | Action::A8f
        | Action::A90
        | Action::A91
        | Action::A92(_)
        | Action::A93
        | Action::A94(_)
        | Action::A95
        | Action::A96
        | Action::A97
        | Action::A98
        | Action::A99
        | Action::Inner(_)
        | Action::A9b
        | Action::A9c
        | Action::A9d
        | Action::A9e
        | Action::A9f
        | Action::Aa0
        | Action::Aa1
        | Action::Aa2
        | Action::Aa3
        | Action::Aa4
        | Action::Aa5
        | Action::Aa6
        | Action::Aa7
        | Action::Aa8
        | Action::Aa9
        | Action::Aaa(_)
        | Action::Aab
        | Action::Aac
        | Action::Aad
        | Action::Aae
        | Action::Aaf
        | Action::Ab0
        | Action::Ab1
        | Action::Ab2
        | Action::Ab3
        | Action::Ab4
        | Action::Ab5
        | Action::Ab6
        | Action::Ab7
        | Action::Ab8
        | Action::Ab9
        | Action::Abb
        | Action::Abc
        | Action::Abd
        | Action::Abe
        | Action::Abf
        | Action::Ac0
        | Action::Ac1
        | Action::Ac2
        | Action::Ac3
        | Action::Ac4
        | Action::Ac5
        | Action::Ac6
        | Action::Ac7
        | Action::Ac8
        | Action::Ac9
        | Action::Aca
        | Action::Acb
        | Action::Acc
        | Action::Acd
        | Action::Ace
        | Action::Acf
        | Action::Ad0
        | Action::Ad1
        | Action::Ad2
        | Action::Ad3
        | Action::Ad4
        | Action::Ad5
        | Action::Ad6
        | Action::Ad7
        | Action::Ad8
        | Action::Ad9
        | Action::Ada
        | Action::Adb
        | Action::Adc
        | Action::Add
        | Action::Ade
        | Action::Adf
        | Action::Ae0
        | Action::Ae1 => false,
    }
}
#[inline(never)]
pub fn seconds(a: &Action, cfg: &DelayConfig) -> Result<f64, ActionError> {
    match a {
        Action::Aba(w) => seconds(&w.inner, cfg),
        Action::A8a(c) => Ok(if c.flag { 0.0 } else { cfg.default_delay }),
        Action::A89(c) => Ok(if c.flag { 0.0 } else { cfg.default_delay }),
        Action::A92(m) => single(m, cfg),
        Action::A86 => Ok(0.0),
        Action::A88(b) => batch(b, cfg),
        Action::A94(o) => order(o, cfg),
        Action::Ab2 => Ok(4.0),
        Action::A87 => Ok(cfg.default_delay),
        Action::A8b => Ok(cfg.default_delay),
        Action::A8c => Ok(cfg.default_delay),
        Action::A8d => Ok(cfg.default_delay),
        Action::A8e => Ok(cfg.default_delay),
        Action::A8f => Ok(cfg.default_delay),
        Action::A90 => Ok(cfg.default_delay),
        Action::A91 => Ok(cfg.default_delay),
        Action::A93 => Ok(cfg.default_delay),
        Action::A95 => Ok(cfg.default_delay),
        Action::A96 => Ok(cfg.default_delay),
        Action::A97 => Ok(cfg.default_delay),
        Action::A98 => Ok(cfg.default_delay),
        Action::A99 => Ok(cfg.default_delay),
        Action::Inner(_) => Ok(cfg.default_delay),
        Action::A9b => Ok(cfg.default_delay),
        Action::A9c => Ok(cfg.default_delay),
        Action::A9d => Ok(cfg.default_delay),
        Action::A9e => Ok(cfg.default_delay),
        Action::A9f => Ok(cfg.default_delay),
        Action::Aa0 => Ok(cfg.default_delay),
        Action::Aa1 => Ok(cfg.default_delay),
        Action::Aa2 => Ok(cfg.default_delay),
        Action::Aa3 => Ok(cfg.default_delay),
        Action::Aa4 => Ok(cfg.default_delay),
        Action::Aa5 => Ok(cfg.default_delay),
        Action::Aa6 => Ok(cfg.default_delay),
        Action::Aa7 => Ok(cfg.default_delay),
        Action::Aa8 => Ok(cfg.default_delay),
        Action::Aa9 => Ok(cfg.default_delay),
        Action::Aaa(_) => Ok(cfg.default_delay),
        Action::Aab => Ok(cfg.default_delay),
        Action::Aac => Ok(cfg.default_delay),
        Action::Aad => Ok(cfg.default_delay),
        Action::Aae => Ok(cfg.default_delay),
        Action::Aaf => Ok(cfg.default_delay),
        Action::Ab0 => Ok(cfg.default_delay),
        Action::Ab1 => Ok(cfg.default_delay),
        Action::Ab3 => Ok(cfg.default_delay),
        Action::Ab4 => Ok(cfg.default_delay),
        Action::Ab5 => Ok(cfg.default_delay),
        Action::Ab6 => Ok(cfg.default_delay),
        Action::Ab7 => Ok(cfg.default_delay),
        Action::Ab8 => Ok(cfg.default_delay),
        Action::Ab9 => Ok(cfg.default_delay),
        Action::Abb => Ok(cfg.default_delay),
        Action::Abc => Ok(cfg.default_delay),
        Action::Abd => Ok(cfg.default_delay),
        Action::Abe => Ok(cfg.default_delay),
        Action::Abf => Ok(cfg.default_delay),
        Action::Ac0 => Ok(cfg.default_delay),
        Action::Ac1 => Ok(cfg.default_delay),
        Action::Ac2 => Ok(cfg.default_delay),
        Action::Ac3 => Ok(cfg.default_delay),
        Action::Ac4 => Ok(cfg.default_delay),
        Action::Ac5 => Ok(cfg.default_delay),
        Action::Ac6 => Ok(cfg.default_delay),
        Action::Ac7 => Ok(cfg.default_delay),
        Action::Ac8 => Ok(cfg.default_delay),
        Action::Ac9 => Ok(cfg.default_delay),
        Action::Aca => Ok(cfg.default_delay),
        Action::Acb => Ok(cfg.default_delay),
        Action::Acc => Ok(cfg.default_delay),
        Action::Acd => Ok(cfg.default_delay),
        Action::Ace => Ok(cfg.default_delay),
        Action::Acf => Ok(cfg.default_delay),
        Action::Ad0 => Ok(cfg.default_delay),
        Action::Ad1 => Ok(cfg.default_delay),
        Action::Ad2 => Ok(cfg.default_delay),
        Action::Ad3 => Ok(cfg.default_delay),
        Action::Ad4 => Ok(cfg.default_delay),
        Action::Ad5 => Ok(cfg.default_delay),
        Action::Ad6 => Ok(cfg.default_delay),
        Action::Ad7 => Ok(cfg.default_delay),
        Action::Ad8 => Ok(cfg.default_delay),
        Action::Ad9 => Ok(cfg.default_delay),
        Action::Ada => Ok(cfg.default_delay),
        Action::Adb => Ok(cfg.default_delay),
        Action::Adc => Ok(cfg.default_delay),
        Action::Add => Ok(cfg.default_delay),
        Action::Ade => Ok(cfg.default_delay),
        Action::Adf => Ok(cfg.default_delay),
        Action::Ae0 => Ok(cfg.default_delay),
        Action::Ae1 => Ok(cfg.default_delay),
    }
}
