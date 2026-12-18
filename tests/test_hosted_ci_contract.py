from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_semgrep_uses_scan_with_failure_on_findings():
    workflow = yaml.safe_load((ROOT / '.github/workflows/security-gates.yml').read_text())
    steps = workflow['jobs']['python-sast']['steps']
    command = next(step['run'] for step in steps if step.get('name') == 'Semgrep OWASP')
    assert command.startswith('semgrep scan ')
    assert '--error' in command


def test_tflint_uses_current_module_option():
    config = (ROOT / 'deploy/terraform/.tflint.hcl').read_text()
    assert 'call_module_type = "all"' in config
    assert 'module = true' not in config
