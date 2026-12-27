use std::process::Command;

fn netlens(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_netlens"))
        .env("NETLENS_STATE_DIR", dir)
        .args(args)
        .output()
        .expect("run netlens");
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn a_listener_marked_as_expected_is_hidden_counted_and_can_be_undone() {
    let dir = std::env::temp_dir().join(format!("netlens-cli-expected-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let socket = std::net::TcpListener::bind("0.0.0.0:0").expect("listen");
    let port = socket.local_addr().unwrap().port();
    let key = format!("|tcp|{port}\"");

    let before = netlens(&dir, &["alerts", "--json"]);
    let line = before
        .lines()
        .find(|l| l.contains("\"key\"") && l.contains(&key))
        .unwrap_or_else(|| panic!("no alert for port {port}: {before}"));
    let program = line.split('|').nth(1).unwrap().to_string();
    let exe = std::env::current_exe().unwrap().display().to_string();

    netlens(
        &dir,
        &[
            "expect",
            "add",
            "--exe",
            &exe,
            "--kind",
            "new_listener",
            "--",
            &program,
        ],
    );
    assert!(!netlens(&dir, &["alerts", "--json"]).contains(&key));
    assert!(netlens(&dir, &["expect", "list"]).contains(&program));

    netlens(&dir, &["expect", "remove", "--", &program]);
    assert!(netlens(&dir, &["alerts", "--json"]).contains(&key));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_listener_is_not_lost_behind_the_row_limit() {
    let dir = std::env::temp_dir().join(format!("netlens-cli-many-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // More sockets than a query returns, all sorting ahead of the one that matters.
    let _many: Vec<_> = (0..600)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("listen"))
        .collect();
    let mut child = Command::new("python3")
        .args(["-I", "-c", "import socket,time\ns=socket.socket();s.bind(('0.0.0.0',0));s.listen()\nprint(s.getsockname()[1],flush=True);time.sleep(30)"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("python3");
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let alerts = netlens(&dir, &["alerts", "--json"]);
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        alerts.contains(&format!("|tcp|{}\"", line.trim())),
        "{alerts}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_exited_process_keeps_its_executable_and_undo_removes_one_rule() {
    let dir = std::env::temp_dir().join(format!("netlens-cli-exited-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let now = netlens::model::now_ms() - 20_000;
    let frame = format!(
        r#"{{"ts_ms":{now},"procs":[{{"pid":4190001,"start_time_ticks":7,"name":"curl","exe":"/usr/bin/curl","sockets":1,"established":0,"connecting":1,"listening":0,"activity":3}}],"ifaces":[],"sockets_total":1,"sockets_unattributed":0,"sockets_ambiguous":0,"pids_permission_denied":0,"pids_truncated":false}}"#
    );
    let event = format!(
        r#"{{"ts_ms":{now},"ts":"x","kind":"repeated_connection_failure","severity":"attention","pid":4190001,"start_time_ticks":7,"process":"curl","title":"t","explanation":"e","evidence":[],"confidence":"medium"}}"#
    );
    std::fs::write(dir.join("history.jsonl"), frame + "\n").unwrap();
    std::fs::write(dir.join("events.jsonl"), event + "\n").unwrap();
    let alerts = netlens(&dir, &["alerts", "--json"]);
    assert!(alerts.contains("\"exe\": \"/usr/bin/curl\""), "{alerts}");

    for exe in ["/a/srv", "/b/srv"] {
        netlens(&dir, &["expect", "add", "--exe", exe, "--", "srv"]);
    }
    netlens(
        &dir,
        &[
            "expect",
            "add",
            "--exe",
            "/a/srv",
            "--kind",
            "new_listener",
            "--",
            "srv",
        ],
    );
    netlens(
        &dir,
        &[
            "expect", "remove", "--exe", "/a/srv", "--kind", "all", "--", "srv",
        ],
    );
    let left = netlens(&dir, &["expect", "list"]);
    assert!(left.contains("kind=new_listener  exe=/a/srv"), "{left}");
    assert!(left.contains("kind=all  exe=/b/srv"), "{left}");
    assert!(!left.contains("kind=all  exe=/a/srv"), "{left}");

    let unknown = Command::new(env!("CARGO_BIN_EXE_netlens"))
        .env("NETLENS_STATE_DIR", &dir)
        .args(["expect", "add", "--", "no-such-program-xyz"])
        .output()
        .unwrap();
    assert!(!unknown.status.success(), "a useless rule was saved");
    let _ = std::fs::remove_dir_all(&dir);
}
