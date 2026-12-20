#![no_main]
// A command an AI agent ran, split into argv, through agent recognition and judgement: tool_of,
// marked (environment), judge (which calls operands and the here-document stripper), and the
// per-record tagger. A panic here is a crash of the root collector or the analyzer.
use pahara::watch::agents::{Spec, Tagger, Workspace, judge};
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let args: Vec<String> = s.split('\n').next().unwrap_or("").split(' ').map(String::from).collect();
    let exe = args.first().cloned().unwrap_or_default();
    let spec = Spec {
        programs: vec!["myagent".into()],
        markers: vec!["MARK".into()],
    };
    let _ = spec.tool_of(&exe, &args);
    let _ = spec.marked(data);
    let homes = vec!["/home/a".into(), "/root".into()];
    for cwd in ["/home/a/proj", "/home/a", "/", "/tmp"] {
        let ws = Workspace::new(cwd, &homes);
        let _ = ws.contains(&s);
        let _ = judge(&exe, &args, cwd, &ws, Some("/usr/bin/pahara"));
    }
    // the tagger parses pid/ppid from the line, then looks them up in /proc (absent here)
    let mut t = Tagger::new(spec, true);
    for line in s.lines().take(50) {
        let _ = t.tag(line);
    }
});
