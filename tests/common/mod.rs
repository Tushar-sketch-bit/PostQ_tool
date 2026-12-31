use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

pub const AUTH_FAILED_MSG: &str = "Decryption failed: wrong key, wrong password, or damaged file.";

pub fn run_pqc_in_dir(cwd: Option<&Path>, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let temp_home = tempfile::tempdir().expect("failed to create temp home");
    let home = cwd.unwrap_or(temp_home.path());
    run_pqc_with_home(cwd, home, args, stdin_data)
}

pub fn run_pqc_with_home(
    cwd: Option<&Path>,
    home: &Path,
    args: &[&str],
    stdin_data: Option<&[u8]>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqc"));
    cmd.env("USERPROFILE", home).env("HOME", home);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("failed to spawn pqc binary");
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input).expect("failed to write piped stdin");
    }
    child
        .wait_with_output()
        .expect("failed to wait on pqc binary")
}

pub fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

pub fn extract_fingerprint(stdout: &str) -> String {
    let line = stdout
        .lines()
        .find(|l| l.starts_with("SHA-256 fingerprint:"))
        .unwrap_or_else(|| panic!("missing fingerprint line in stdout:\n{stdout}"));
    let fp = line
        .split_once(':')
        .map(|(_, rhs)| rhs.trim().to_owned())
        .unwrap();
    assert_eq!(fp.len(), 64, "fingerprint must be 64 hex chars: {fp}");
    assert!(
        fp.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "fingerprint must be lowercase hex: {fp}"
    );
    fp
}
