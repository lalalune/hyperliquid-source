def extend(p):
    records = p / "base/src/records.rs"
    text = records.read_text().replace("pub fn text(&mut self, now: NaiveDateTime, text: &mut String)", "#[inline(never)] pub fn text(&mut self, now: NaiveDateTime, mut text: String)")
    records.write_text(text.replace("let _ = serde_json::to_string(record).map(|mut text| liner.text(*now, &mut text));", "let Ok(line) = serde_json::to_string(record) else {return}; liner.text(*now, line)"))
    api = p/"vendor/serde_core-1.0.229/src/ser/mod.rs"
    api.write_text(api.read_text().replace("/// Emit two typed identifiers", """
    /// Encode the error following the status field.
    fn rejected_fields<A: Serialize, B: Serialize, E: Serialize>(
        self, parts: &(&str, A, B, &str, &E)
    ) -> Result<Self::Ok, Self::Error> {
        parts.serialize(self)
    }

    /// Emit two typed identifiers"""))
    js = p/"vendor/serde_json-1.0.154/src/tagged.rs"
    text = js.read_text()
    method = text[text.index("        #[inline(always)]\n        fn tx_fields"):text.index("        #[inline(always)]\n        fn evict_fields")]
    method = method.replace("tx_fields<A: Serialize, B: Serialize>", "rejected_fields<A: Serialize, B: Serialize, E: Serialize>").replace("A, B, &str)", "A, B, &str, &E)")
    end = method.rindex("            self.formatter")
    method = method[:end] + """
            let error = parts.4;
            tri!(self.formatter.begin_array_value(&mut self.writer, false).map_err(Error::io));
            tri!(error.serialize(&mut *self));
            tri!(self.formatter.end_array_value(&mut self.writer).map_err(Error::io));
""" + method[end:]
    js.write_text(text.replace("    () => {", "    () => {\n"+method))
