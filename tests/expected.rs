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
