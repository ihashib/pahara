#![no_main]
// auditd records, line by line, through the command and decoy detector.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut w = pahara::watch::detect::ExecWatch::default();
    w.decoys.insert("pahara-decoy1".into(), "/x".into());
    w.decoy_owner.insert("pahara-decoy1".into(), 1000);
    w.service_users = vec!["www-data".into()];
    w.users.insert(33, "www-data".into());
    for line in String::from_utf8_lossy(data).lines() {
        let _ = w.feed(line);
    }
});
