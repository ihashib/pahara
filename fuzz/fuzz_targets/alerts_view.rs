#![no_main]
// The events-log parser behind `pahara alerts`: the list view and the single-alert view, over
// arbitrary log bytes (the log holds attacker-influenced command text).
use pahara::watch::view::{list, one};
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let _ = list(&s, 30, 100);
    let _ = list(&s, 1, 40);
    // an id taken from the input, and a fixed one
    let id = s.split_whitespace().last().unwrap_or("00000000");
    let _ = one(&s, id);
    let _ = one(&s, "deadbeef");
});
