"""Offline deployment contract tests using synthetic command stubs."""
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy/deploy.sh"
DIGEST = "registry.example/shop@sha256:" + "a" * 64


@pytest.fixture
def harness(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls"
    stub = '''#!/bin/bash
printf '%s' "$(basename "$0")" >> "$CALL_LOG"
printf ' <%s>' "$@" >> "$CALL_LOG"
printf '\\n' >> "$CALL_LOG"
case "$(basename "$0")" in
 uname) echo "${ARCH:-arm64}" ;;
 git) if [[ "$1" == rev-parse ]]; then printf '%040d\\n' 0; elif [[ "${DIRTY:-}" == yes ]]; then echo ' M changed'; fi ;;
 ssh) if [[ "$*" == *'docker inspect'* ]]; then echo "$DIGEST"; fi ;;
 curl) echo '{}' ;;
esac
'''
    for name in ("uname", "git", "ssh", "rsync", "kubectl", "curl", "sleep"):
        path = bin_dir / name
        path.write_text(stub)
        path.chmod(0o755)
    env = {**os.environ, "HOME": str(home), "PATH": f"{bin_dir}:{os.environ['PATH']}",
           "CALL_LOG": str(log), "OCIR_REPO": "registry.example/shop", "DNS_DOMAIN": "example.invalid", "DIGEST": DIGEST}
    for name in ("OCI_PROFILE", "REMOTE_HOST", "OCI_DEMO_ROOT"):
        env.pop(name, None)
    def run(*args, **changes):
        result = subprocess.run(["/bin/bash", str(SCRIPT), *args], cwd=tmp_path,
                                env={**env, **changes}, capture_output=True, text=True)
        return result, log.read_text() if log.exists() else ""
    return home, run


def builder(home, profile="test"):
    directory = home / ".oci-demo"
    directory.mkdir(exist_ok=True)
    key = home / "id_ed25519"
    known = home / "known_hosts"
    key.write_text("synthetic")
    known.write_text("synthetic")
    (directory / f"builder-{profile}.env").write_text(
        f"REMOTE_HOST=builder.example\nREMOTE_USER=opc\nREMOTE_IDENTITY_FILE={key}\n"
        f"REMOTE_KNOWN_HOSTS={known}\nBUILDER_PROFILE={profile}\nBUILDER_ARCH=x86_64\n")
    return key, known


@pytest.mark.parametrize("arch", ["arm64", "aarch64"])
def test_arm_requires_profile_for_build(harness, arch):
    _, run = harness
    result, calls = run("--build-only", ARCH=arch)
    assert result.returncode != 0
    assert "ssh " not in calls and "rsync " not in calls


def test_rollout_only_does_not_require_builder(harness):
    _, run = harness
    result, calls = run("--rollout-only")
    assert result.returncode == 0, result.stderr
    assert "kubectl " in calls and "ssh " not in calls


@pytest.mark.parametrize("via_env", [False, True])
def test_profile_uses_pinned_ssh_and_digest(harness, via_env):
    home, run = harness
    key, known = builder(home)
    args = () if via_env else ("--profile", "test")
    result, calls = run(*args, **({"OCI_PROFILE": "test"} if via_env else {}))
    assert result.returncode == 0, result.stderr
    for option in ("KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                   "HostKeyAlgorithms=ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
                   "PubkeyAcceptedAlgorithms=ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
                   "StrictHostKeyChecking=yes", f"UserKnownHostsFile={known}", str(key)):
        assert option in calls
    assert "docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}'" in calls
    assert DIGEST in calls and DIGEST in result.stdout


def test_dirty_tree_rejected_before_remote_operations(harness):
    home, run = harness
    builder(home)
    result, calls = run("--profile", "test", "--build-only", DIRTY="yes")
    assert result.returncode != 0
    assert "ssh " not in calls and "rsync " not in calls


def test_missing_profile_env_invokes_ensure(harness, tmp_path):
    home, run = harness
    builder(home)
    saved = (home / '.oci-demo/builder-test.env').read_text()
    (home / '.oci-demo/builder-test.env').unlink()
    root = tmp_path / 'oci-demo'
    (root / 'scripts').mkdir(parents=True)
    script = root / 'scripts/tenant_builder.py'
    script.write_text("import os, pathlib, sys\npathlib.Path(os.environ['CALL_LOG']).write_text('ensure ' + ' '.join(sys.argv[1:]) + '\\n')\npathlib.Path(os.environ['HOME'], '.oci-demo/builder-test.env').write_text(" + repr(saved) + ")\n")
    result, calls = run('--profile', 'test', '--build-only', OCI_DEMO_ROOT=str(root))
    assert result.returncode == 0, result.stderr
    assert 'ensure ensure --profile test --configure-ocir' in calls


def test_x86_build_without_profile(harness):
    _, run = harness
    result, calls = run("--build-only", ARCH="x86_64")
    assert result.returncode == 0, result.stderr
    assert "rsync " in calls and DIGEST in result.stdout


def test_digest_selects_matching_entry(harness):
    home, run = harness
    builder(home)
    result, calls = run("--profile", "test", DIGEST="other.example/shop@sha256:" + "b" * 64 + "\n" + DIGEST)
    assert result.returncode == 0, result.stderr
    assert f"<app={DIGEST}>" in calls


@pytest.mark.parametrize("digest", ["", "other.example/shop@sha256:" + "b" * 64, "registry.example/shop@sha256:invalid"])
def test_missing_valid_digest_fails_closed(harness, digest):
    home, run = harness
    builder(home)
    result, calls = run("--profile", "test", DIGEST=digest)
    assert result.returncode != 0
    assert "kubectl " not in calls


def test_conflicting_modes_rejected(harness):
    _, run = harness
    result, calls = run("--build-only", "--rollout-only")
    assert result.returncode != 0
    assert "cannot be combined" in result.stderr
    assert "ssh " not in calls and "rsync " not in calls and "kubectl " not in calls


def test_rsync_ssh_quotes_paths_with_spaces(harness):
    home, run = harness
    directory = home / ".oci-demo"
    directory.mkdir()
    key = home / "key with spaces ed25519"
    known = home / "known hosts"
    key.write_text("synthetic")
    known.write_text("synthetic")
    (directory / "builder-test.env").write_text(
        f"REMOTE_HOST=builder.example\nREMOTE_USER=opc\nREMOTE_IDENTITY_FILE='{key}'\n"
        f"REMOTE_KNOWN_HOSTS='{known}'\nBUILDER_PROFILE=test\nBUILDER_ARCH=x86_64\n")
    result, calls = run("--profile", "test", "--build-only")
    assert result.returncode == 0, result.stderr
    rsync_call = next(line for line in calls.splitlines() if line.startswith("rsync "))
    assert "<-e> <'ssh' " in rsync_call
    assert "<-e> < 'ssh'" not in rsync_call
    assert f"'{key}'" in rsync_call
    assert f"'UserKnownHostsFile={known}'" in rsync_call
    assert "\\ " not in rsync_call
