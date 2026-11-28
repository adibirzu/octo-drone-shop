from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_dependabot_batches_minor_and_patch_updates():
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
    for update in config["updates"]:
        assert 0 < update.get("open-pull-requests-limit", 0) <= 5, update
        groups = update.get("groups", {})
        assert any(
            group.get("patterns") == ["*"]
            and set(group.get("update-types", [])) == {"minor", "patch"}
            for group in groups.values()
        ), update


def test_security_and_unit_tests_run_for_all_pr_and_main_changes():
    workflow = yaml.safe_load((ROOT / ".github/workflows/security-gates.yml").read_text())
    triggers = workflow.get("on", workflow.get(True))
    for event in ("pull_request", "push"):
        settings = triggers[event] or {}
        assert "paths" not in settings and "paths-ignore" not in settings
        assert "branches-ignore" not in settings
        if event == "push":
            assert "main" in settings["branches"]
    jobs = workflow["jobs"]
    for name in ("python-sast", "node-audit", "secret-scan", "unit-tests"):
        assert "if" not in jobs[name]
    commands = "\n".join(step.get("run", "") for step in jobs["unit-tests"]["steps"])
    assert "pytest" in commands
    assert "services/async-worker/tests" in commands
