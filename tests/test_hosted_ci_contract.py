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


def test_terraform_initializes_in_configuration_directory_without_unconfigured_plugin():
    workflow = yaml.safe_load((ROOT / '.github/workflows/security-gates.yml').read_text())
    steps = workflow['jobs']['terraform-lint']['steps']
    assert any(step.get('run') == 'tflint --chdir=deploy/terraform --init' for step in steps)
    assert 'plugin "oci"' not in (ROOT / 'deploy/terraform/.tflint.hcl').read_text()


def test_trivy_action_is_pinned_to_published_commit():
    workflow = yaml.safe_load((ROOT / '.github/workflows/security-gates.yml').read_text())
    steps = workflow['jobs']['container-scan']['steps']
    assert any(step.get('uses', '') == 'aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25' for step in steps)


def test_added_line_scan_runs_on_any_platform_with_gitleaks():
    import ast
    tree = ast.parse((ROOT / 'tests/test_local_ci_gate.py').read_text())
    func = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'test_added_line_scan_reports_only_locations_and_count')
    decorators = ' '.join(ast.unparse(d) for d in func.decorator_list)
    assert 'sys.platform' not in decorators
    assert 'shutil.which' in decorators and 'gitleaks' in decorators
