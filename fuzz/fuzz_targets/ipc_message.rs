#![no_main]
// Raw bytes into the analyzer's message reader.
use std::io::Write;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let (mut a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
    let _ = a.write_all(data);
    drop(a);
    while let Ok(Some(_)) = pahara::ipc::read(&mut b) {}
});
