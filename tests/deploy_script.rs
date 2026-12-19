use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "firodata-deploy-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deploy_sh_validates_cache_mb_upgrades_legacy_env_and_preserves_hand_edited_env() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("deploy.sh");

    // 1. Non-numeric `--cache-mb` must be rejected by option validation.
    let bad_cache = Command::new("bash")
        .arg(&script)
        .args(["--http", "--cache-mb", "2G"])
        .output()
        .unwrap();
    assert!(!bad_cache.status.success());
    let stderr = String::from_utf8_lossy(&bad_cache.stderr);
    assert!(
        stderr.contains("invalid --cache-mb"),
        "expected invalid --cache-mb validation failure, got: {stderr}"
    );

    // 2. Embedded newlines in `--extra-args` must be rejected before writing unit files.
    let bad_newline = Command::new("bash")
        .arg(&script)
        .args(["--http", "--extra-args", "--no-tor\nExecStart=/bin/false"])
        .output()
        .unwrap();
    assert!(!bad_newline.status.success());
    let nl_err = String::from_utf8_lossy(&bad_newline.stderr);
    assert!(
        nl_err.contains("newline") || nl_err.contains("control"),
        "expected newline/control validation error, got: {nl_err}"
    );

    // 3. `write_firodata_env_file` writes managed marker + mimalloc tuning on fresh install,
    //    upgrades pre-marker stock `/etc/default/firodata` cleanly, updates managed files,
    //    and preserves hand-edited files whose marker was removed.
    let guard = TempDirGuard::new("env");
    let env_file = guard.0.join("firodata.env");
    let harness = format!(
        r#"set -euo pipefail
source "{script}"
NETWORK="main"
DATA_DIR="/var/lib/firodata"
CACHE_MB="1024"
LISTEN="127.0.0.1:7777"
NETWORK_SET=0; DATA_DIR_SET=0; CACHE_MB_SET=0; LISTEN_SET=0
LEGACY_STATE_UPGRADE=0
write_firodata_env_file "{env}" "0"
grep -q '^# Managed by firodata-rs deploy.sh$' "{env}"
grep -q '^MIMALLOC_ALLOW_THP=0$' "{env}"

# Managed file updates cleanly on upgrade
CACHE_MB="2048"
write_firodata_env_file "{env}" "0"
grep -q '^FIRODATA_CACHE_MB=2048$' "{env}"

# Pre-rename managed marker (`# Managed by data.firo.one deploy.sh`) upgrades cleanly
cat >"{env}" <<'PRE_RENAME'
# Managed by data.firo.one deploy.sh
FIRODATA_NETWORK=main
FIRODATA_DATA_DIR=/var/lib/firodata
FIRODATA_CACHE_MB=1024
FIRODATA_LISTEN=127.0.0.1:7777
FIRODATA_TRUST_PROXY=true
RUST_LOG=info
PRE_RENAME
CACHE_MB="1536"
write_firodata_env_file "{env}" "0"
grep -q '^# Managed by firodata-rs deploy.sh$' "{env}"
grep -q '^FIRODATA_CACHE_MB=1536$' "{env}"

# Legacy pre-marker stock /etc/default/firodata upgrades cleanly when LEGACY_STATE_UPGRADE=1
cat >"{env}" <<'LEGACY_STOCK'
FIRODATA_NETWORK=main
FIRODATA_DATA_DIR=/var/lib/firodata
FIRODATA_CACHE_MB=1024
FIRODATA_LISTEN=127.0.0.1:7777
FIRODATA_TRUST_PROXY=true
RUST_LOG=info
LEGACY_STOCK
SAVED_NETWORK="main"
SAVED_DATA_DIR="/var/lib/firodata"
SAVED_CACHE_MB="1024"
SAVED_LISTEN="127.0.0.1:7777"
LEGACY_STATE_UPGRADE=1
CACHE_MB="991"
write_firodata_env_file "{env}" "0"
grep -q '^# Managed by firodata-rs deploy.sh$' "{env}"
grep -q '^FIRODATA_CACHE_MB=991$' "{env}"
grep -q '^MIMALLOC_ALLOW_THP=0$' "{env}"

# Operator removes managed marker and adds FIRODATA_NO_TOR=true -> preserved untouched
LEGACY_STATE_UPGRADE=0
cat >"{env}" <<'CUSTOM'
FIRODATA_NETWORK=main
FIRODATA_DATA_DIR=/var/lib/firodata
FIRODATA_CACHE_MB=2048
FIRODATA_LISTEN=127.0.0.1:7777
FIRODATA_TRUST_PROXY=true
FIRODATA_NO_TOR=true
RUST_LOG=info
CUSTOM

CACHE_MB="1024"
write_firodata_env_file "{env}" "0"
grep -q '^FIRODATA_NO_TOR=true$' "{env}"
grep -q '^FIRODATA_CACHE_MB=2048$' "{env}"
"#,
        script = script.display(),
        env = env_file.display(),
    );
    let out = Command::new("bash")
        .args(["-c", &harness])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "env preservation harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Systemd unit must allow enough stop timeout for an in-flight redb batch commit.
    let script_body = fs::read_to_string(&script).unwrap();
    assert!(
        script_body.contains("TimeoutStopSec=180s"),
        "deploy.sh must configure TimeoutStopSec=180s"
    );
    assert!(
        !script_body.contains("TimeoutStopSec=30s"),
        "deploy.sh must not keep the legacy 30s TimeoutStopSec"
    );
}

#[test]
fn deploy_sh_auto_sizes_default_cache_mb_from_ram() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("deploy.sh");

    let harness = format!(
        r#"set -euo pipefail
source "{}"
assert_eq() {{
  local got="$1" expected="$2"
  if [[ "$got" != "$expected" ]]; then
    printf 'expected %s, got %s\n' "$expected" "$got" >&2
    exit 1
  fi
}}
assert_eq "$(default_cache_mb_for_mem_kb "")" "1024"
assert_eq "$(default_cache_mb_for_mem_kb 0)" "1024"
assert_eq "$(default_cache_mb_for_mem_kb 262144)" "128"
assert_eq "$(default_cache_mb_for_mem_kb 1048576)" "128"
assert_eq "$(default_cache_mb_for_mem_kb 2097152)" "256"
assert_eq "$(default_cache_mb_for_mem_kb 4194304)" "512"
assert_eq "$(default_cache_mb_for_mem_kb 8118272)" "991"
assert_eq "$(default_cache_mb_for_mem_kb 8388608)" "1024"
assert_eq "$(default_cache_mb_for_mem_kb 16777216)" "2048"
assert_eq "$(default_cache_mb_for_mem_kb 33554432)" "4096"
assert_eq "$(default_cache_mb_for_mem_kb 67108864)" "8192"
"#,
        script.display()
    );
    let out = Command::new("bash")
        .args(["-c", &harness])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "auto-size cache_mb harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
