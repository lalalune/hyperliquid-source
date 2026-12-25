    fn begin4(&mut self, label: &&str) -> Result<()> {
        let f = &mut self.formatter;
        let w = &mut self.writer;
        tri!(f.begin_array(w).map_err(Error::io));
        tri!(f.begin_array_value(w, true).map_err(Error::io));
        tri!(format_escaped_str(w, f, *label).map_err(Error::io));
        tri!(f.end_array_value(w).map_err(Error::io));
        tri!(f.begin_array_value(w, false).map_err(Error::io));
        Ok(())
    }
