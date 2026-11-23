"""Kubernetes runtime security and parsed-value compatibility contracts."""

import copy
import hashlib
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
# Canonical parsed YAML at a6a44a9, before the permitted hardening additions.
BASELINE = {
    "deploy/k8s/deployment.yaml":
        "ee7e959ec7d562a2af387d30b2bbed0bb3508df6891c3b07701830559d24735c",
    "deploy/k8s/workflow-gateway.yaml":
        "ab6db18eb9afd89ef7a93df274ff08743bf3f61cbd2a8ad7c38cd027ac7e765b",
    "services/async-worker/k8s/deployment.yaml":
        "33c22640012ecdc512935a3bfd75ed52dbca71efe83b52d472659bfc5dc543e8",
}
POD_SECURITY = {
    "runAsNonRoot": True,
    "runAsUser": 10001,
    "runAsGroup": 10001,
    "fsGroup": 10001,
    "seccompProfile": {"type": "RuntimeDefault"},
}
CONTAINER_SECURITY = {
    "allowPrivilegeEscalation": False,
    "readOnlyRootFilesystem": True,
    "capabilities": {"drop": ["ALL"]},
}
SCRATCH_ENV = [
    {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"},
    {"name": "TMPDIR", "value": "/tmp"},
]
SCRATCH_VOLUME = {"name": "runtime-tmp", "emptyDir": {}}
SCRATCH_MOUNT = {"name": "runtime-tmp", "mountPath": "/tmp"}


def load_documents(path):
    return list(yaml.safe_load_all((ROOT / path).read_text()))


@pytest.mark.parametrize("path", BASELINE)
def test_non_root_read_only_runtime_with_writable_scratch(path):
    documents = load_documents(path)
    deployment, = [doc for doc in documents if doc["kind"] == "Deployment"]
    pod = deployment["spec"]["template"]["spec"]
    assert pod.get("securityContext") == POD_SECURITY
    assert SCRATCH_VOLUME in pod.get("volumes", [])
    for container in pod["containers"]:
        assert container.get("securityContext") == CONTAINER_SECURITY
        assert SCRATCH_MOUNT in container.get("volumeMounts", [])
        for variable in SCRATCH_ENV:
            assert variable in container["env"]
        assert not any(
            "sqlite:" in entry.get("value", "")
            for entry in container["env"]
        )


@pytest.mark.parametrize("path,expected", BASELINE.items())
def test_original_deployment_service_and_other_documents_preserved(path, expected):
    documents = copy.deepcopy(load_documents(path))
    for document in documents:
        if document["kind"] != "Deployment":
            continue
        pod = document["spec"]["template"]["spec"]
        pod.pop("securityContext", None)
        volumes = pod.get("volumes", [])
        if SCRATCH_VOLUME in volumes:
            volumes.remove(SCRATCH_VOLUME)
        if not volumes:
            pod.pop("volumes", None)
        for container in pod["containers"]:
            container.pop("securityContext", None)
            mounts = container.get("volumeMounts", [])
            if SCRATCH_MOUNT in mounts:
                mounts.remove(SCRATCH_MOUNT)
            if not mounts:
                container.pop("volumeMounts", None)
            for variable in SCRATCH_ENV:
                if variable in container["env"]:
                    container["env"].remove(variable)
    canonical = json.dumps(documents, sort_keys=True, separators=(",", ":"))
    assert hashlib.sha256(canonical.encode()).hexdigest() == expected
