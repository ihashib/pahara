#![no_main]
// Certificate expiry dates are read from PEM/DER in safe Rust (files that containers and web servers control).
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = pahara::audit::cert_not_after(&String::from_utf8_lossy(data));
});
