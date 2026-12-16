//! Fuzz smoke tests: every parser of untrusted text gets tens of thousands of random and mutated inputs and must
//! never panic, hang or over-allocate. (Coverage-guided fuzzing with cargo-fuzz lives in fuzz/ and runs in CI.)
//! Deterministic: a fixed seed, so a failure always reproduces.

use std::io::Write;
use std::os::unix::net::UnixStream;

use pahara::watch::{collector, detect};
use pahara::{config, ipc, migrate, respond};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const SPICE: &[&str] = &[
    "\0",
    "\n",
    "\r\n",
    "\"",
    "'",
    "\\",
    "=",
    ":",
    "%",
    "$(",
    "`",
    ";",
    "|",
    "&",
    ">",
    "<",
    "{",
    "}",
    "[",
    "]",
    "\u{FEFF}",
    "\u{202E}",
    "🦀",
    "é",
    "4294967295",
    "-1",
    "99999999999999999999",
    "ffffffffffffffff",
    "/dev/tcp/1.2.3.4/4444",
    "key=\"decoy1\"",
    "a0=",
    "argc=999999",
    "msg=audit(1.0:1):",
    "type=EOE",
    "SHA256:",
    "Accepted ",
    "from ",
    "for ",
    "COMMAND=",
    "SRC=",
    "DPT=",
    "notAfter=",
];

fn mutate(r: &mut Rng, seed: &str) -> String {
    let mut b: Vec<u8> = seed.as_bytes().to_vec();
    for _ in 0..=r.below(6) {
        match r.below(6) {
            0 if !b.is_empty() => {
                let i = r.below(b.len());
                b[i] ^= 1 << r.below(8);
            }
            1 if !b.is_empty() => {
                let i = r.below(b.len());
                b.truncate(i);
            }
            2 => {
                let i = r.below(b.len() + 1);
                let s = SPICE[r.below(SPICE.len())].as_bytes();
                b.splice(i..i, s.iter().copied());
            }
            3 if !b.is_empty() => {
                let (i, j) = (r.below(b.len()), r.below(b.len()));
                let (a, z) = (i.min(j), i.max(j));
                let chunk: Vec<u8> = b[a..z].to_vec();
                b.extend(chunk);
            }
            4 => b.push(r.next() as u8),
            _ => {
                let n = r.below(64);
                b.extend((0..n).map(|_| r.next() as u8));
            }
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn run(seeds: &[&str], iterations: usize, mut f: impl FnMut(&str)) {
    let mut r = Rng(0x5EC_A6E7);
    for s in seeds {
        f(s);
    }
    for _ in 0..iterations {
        let s = seeds[r.below(seeds.len())];
        f(&mutate(&mut r, s));
    }
}

#[test]
fn audit_records() {
    let seeds = [
        r#"type=SYSCALL msg=audit(1700000000.1:901): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2 auid=1000 uid=0 comm="x" exe="/usr/bin/x" key="exec""#,
        r#"type=EXECVE msg=audit(1700000000.1:901): argc=3 a0="bash" a1="-c" a2=62617368202D69203E26202F6465762F7463702F312E322E332E342F3434343420303E2631"#,
        r#"type=EXECVE msg=audit(1700000000.1:902): argc=2 a0="x" a1[0]="abc" a1[1]="def" a1_len=6"#,
        r#"type=CWD msg=audit(1700000000.1:901): cwd=2F746D70"#,
        "type=EOE msg=audit(1700000000.1:901):",
    ];
    let mut w = detect::ExecWatch::default();
    w.decoys.insert("decoy1".into(), "/x".into());
    run(&seeds, 40_000, |l| {
        let _ = w.feed(l);
    });
}

#[test]
fn journal_kernel_packages_docker_web() {
    let journal = [
        r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for hash from 1.2.3.4 port 1 ssh2: ED25519 SHA256:abc","_UID":"0","_COMM":"sshd"}"#,
        r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Disconnected from user hash 1.2.3.4 port 5","_UID":"1000"}"#,
        r#"{"SYSLOG_IDENTIFIER":"sudo","MESSAGE":"hash : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"}"#,
        r#"{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":[73,110,118,97,108,105,100,32,117,115,101,114]}"#,
    ];
    run(&journal, 30_000, |l| {
        if let Some(e) = detect::journal_entry(l) {
            let _ = detect::journal_checked(&e);
        }
    });
    let mut usb = String::new();
    let kernel = [
        "[UFW BLOCK] IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22 SYN URGP=0",
        "usb 1-1: New USB device found, idVendor=0781, idProduct=5567",
        "usb-storage 1-1:1.0",
    ];
    run(&kernel, 20_000, |l| {
        let _ = detect::kernel(l, &mut usb, true);
    });
    run(
        &["2026-12-14 06:00:01 upgrade curl:amd64 8.5.0-2 8.5.0-3"],
        10_000,
        |l| {
            let _ = detect::package(l);
        },
    );
    run(
        &[
            r#"{"Type":"container","Action":"start","Actor":{"Attributes":{"name":"w","image":"i"}}}"#,
        ],
        10_000,
        |l| {
            let _ = detect::docker(l);
        },
    );
    run(
        &[
            r#"1.2.3.4 - - [x] "GET /.env HTTP/1.1" 404 0"#,
            r#"{"request":{"client_ip":"1.2.3.4","uri":"/wp-login.php"}}"#,
        ],
        20_000,
        |l| {
            let _ = detect::web_probe(l);
        },
    );
}

#[test]
fn settings_and_shell_configs() {
    run(
        &[
            "[mail]\nto = [\"a@b.c\"]\n[schedule]\nhour = 1\ntimezone = \"Asia/Dhaka\"\n[autoban]\nnever = [\"10.0.0.0/8\"]\n",
        ],
        20_000,
        |t| {
            if let Ok(c) = config::Config::parse(t) {
                let _ = c.problems();
            }
        },
    );
    run(
        &[
            "SMTP_PASS='a'\\''b'\nMAIL_TO=\"x@y.z\"\nexport A=1 # c\nAUDIT_HOUR=01\nLOCKDOWN_KILL_PORTS=\"3000 3001\"\n",
        ],
        20_000,
        |t| {
            let m = migrate::from_shell(t);
            let _ = m.config.problems();
        },
    );
}

#[test]
fn file_diffs() {
    let mut r = Rng(7);
    for _ in 0..5_000 {
        let a = mutate(
            &mut r,
            "root:x:0:0\nhash:x:1000:1000\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoodKeyBodyThatIsLongEnough me\n",
        );
        let b = mutate(&mut r, &a);
        let d = collector::diff(&a, &b);
        assert!(d.len() <= 30 && d.iter().all(|l| l.chars().count() <= 200));
    }
}

#[test]
fn ipc_and_responder_messages() {
    // Random frames into the analyzer's reader: must error out cleanly, never panic or allocate wildly.
    let mut r = Rng(99);
    for _ in 0..3_000 {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let body = mutate(
            &mut r,
            r#"{"t":"file_changed","path":"/etc/passwd","change":"changed","diff":["+x"],"secret":false}"#,
        );
        let len: u32 = if r.below(10) == 0 {
            r.next() as u32
        } else {
            body.len() as u32
        };
        let _ = a.write_all(&len.to_be_bytes());
        let _ = a.write_all(body.as_bytes());
        drop(a);
        let _ = ipc::read(&mut b);
    }
    run(
        &[
            r#"{"do":"ban","ip":"45.33.32.156","reason":"scan"}"#,
            r#"{"do":"isolate","ssh_from":["1.2.3.4"]}"#,
        ],
        30_000,
        |t| {
            if let Ok(req) = serde_json::from_str::<respond::Request>(t) {
                // anything that parses must be one of the fixed requests with typed values
                let _ = serde_json::to_string(&req).unwrap();
            }
        },
    );
}
