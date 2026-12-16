#![no_main]
// The settings file and the shell tool's settings (migration).
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    if let Ok(c) = pahara::config::Config::parse(&s) {
        let _ = c.problems();
    }
    let _ = pahara::migrate::from_shell(&s).config.problems();
});
