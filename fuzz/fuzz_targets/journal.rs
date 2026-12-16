#![no_main]
// journald JSON lines, kernel lines, package lines, docker events and web logs.
use pahara::watch::detect;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    if let Some(e) = detect::journal_entry(&s) {
        let _ = detect::journal_checked(&e);
        let _ = detect::believable(&e);
    }
    let mut usb = String::new();
    let _ = detect::kernel(&s, &mut usb, true);
    let _ = detect::package(&s);
    let _ = detect::docker(&s);
    let _ = detect::web_probe(&s);
});
