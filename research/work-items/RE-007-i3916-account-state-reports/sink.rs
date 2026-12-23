/// Keep the diagnostic clock and rollover clock separate.
impl Writer {
    #[inline(always)]
    pub fn write_account<A: Serialize, B: serde_json::ser::AccountBatch>(
        &mut self,
        now: NaiveDateTime,
        record: &(A, B),
    ) {
        let rolled = self.rolled(now);
        if let Some(liner) = &mut self.liner {
            if let Some(((date, hour), path)) = rolled {
                *liner = Liner::new(path);
                self.date = date;
                self.hour = hour;
            }
            Line { liner, now }.emit_account(record);
            self.last = now;
            if self.flushed && FLUSH.load(Ordering::Relaxed) {
                self.flush();
            }
        }
    }
}

impl Line<'_> {
    #[inline(always)]
    fn emit_account<A: Serialize, B: serde_json::ser::AccountBatch>(self, record: &(A, B)) {
        put_account(self.liner, &self.now, record)
    }
}
#[inline(never)]
pub fn put_account<A: Serialize, B: serde_json::ser::AccountBatch>(
    liner: &mut Liner,
    now: &NaiveDateTime,
    record: &(A, B),
) {
    let _ = serde_json::ser::format_account(record).map(|mut text| liner.text(*now, &mut text));
}
