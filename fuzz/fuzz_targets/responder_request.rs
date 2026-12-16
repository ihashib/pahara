#![no_main]
// Requests to the root responder: only the fixed, typed requests may parse.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(r) = serde_json::from_slice::<pahara::respond::Request>(data) {
        let _ = serde_json::to_vec(&r).unwrap();
    }
});
