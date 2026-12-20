#![no_main]
// /proc/net/tcp-style tables through the reverse-shell socket parser (runs in the root collector).
use pahara::watch::collector::tcp_peer;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    // split the input: first line is the inode list, the rest is the table
    let (inodes_line, table) = s.split_once('\n').unwrap_or((&s, ""));
    let inodes: Vec<String> = inodes_line.split(',').map(|x| x.trim().to_string()).collect();
    let _ = tcp_peer(table, &inodes);
    let _ = tcp_peer(&s, &["0".into(), "4294967295".into(), inodes_line.to_string()]);
});
