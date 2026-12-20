/// Copy the last scalar before writing the separator.
#[inline]
fn report_copy<L: Serialize + AsRef<str>, A: Serialize, B: Serialize + Copy>(
    self,
    parts: &(L, A, B),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Borrow a measurement in place.
#[inline]
fn report_measurement<L: Serialize + AsRef<str>, A: Serialize, B: Serialize>(
    self,
    parts: &(L, A, B),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Copy the flag and borrow the following measurement.
#[inline]
fn report_flagged_measurement<
    L: Serialize + AsRef<str>,
    A: Serialize,
    B: Serialize + Copy,
    C: Serialize,
>(
    self,
    parts: &(L, A, B, C),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit the measurement and a final text message.
#[inline]
fn report_measurement_error<
    L: Serialize + AsRef<str>,
    A: Serialize,
    B: Serialize,
    C: Serialize + AsRef<str>,
>(
    self,
    parts: &(L, A, B, C),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}

/// Emit the flag, measurement and final text message.
#[inline]
fn report_flagged_error<
    L: Serialize + AsRef<str>,
    A: Serialize,
    B: Serialize + Copy,
    C: Serialize,
    D: Serialize + AsRef<str>,
>(
    self,
    parts: &(L, A, B, C, D),
) -> Result<Self::Ok, Self::Error> {
    parts.serialize(self)
}
