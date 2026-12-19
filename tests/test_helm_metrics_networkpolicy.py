"""Helm chart metrics NetworkPolicy configuration and template checks."""

import json
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CHART_DIR = ROOT / "deploy" / "helm" / "reality-kernel"
VALUES_YAML = CHART_DIR / "values.yaml"
SCHEMA_JSON = CHART_DIR / "values.schema.json"
NETPOL_YAML = CHART_DIR / "templates" / "networkpolicy.yaml"


def test_values_and_schema_declare_metrics_network_policy():
    values_text = VALUES_YAML.read_text(encoding="utf-8")
    assert re.search(r"(?m)^metrics:\s*$", values_text)
    assert re.search(r"(?m)^  networkPolicy:\s*$", values_text)
    assert re.search(r"(?m)^    enabled:\s*true\s*$", values_text)
    assert re.search(r'(?m)^    fromNamespace:\s*""\s*$', values_text)

    schema = json.loads(SCHEMA_JSON.read_text(encoding="utf-8"))
    np_schema = schema["properties"]["metrics"]["properties"]["networkPolicy"]
    assert np_schema["type"] == "object"
    assert np_schema["additionalProperties"] is False
    assert np_schema["properties"]["enabled"]["type"] == "boolean"
    ns_pattern = re.compile(np_schema["properties"]["fromNamespace"]["pattern"])
    assert ns_pattern.match("")
    assert ns_pattern.match("monitoring")
    assert not ns_pattern.match("Invalid_Namespace")


def test_network_policy_template_structure():
    tpl = NETPOL_YAML.read_text(encoding="utf-8")
    assert "kind: NetworkPolicy" in tpl
    assert "apiVersion: networking.k8s.io/v1" in tpl
    assert "kubernetes.io/metadata.name:" in tpl
    assert ".Release.Namespace" in tpl
    assert ".Values.metrics.port" in tpl


@pytest.mark.skipif(shutil.which("helm") is None, reason="needs helm")
def test_helm_template_renders_metrics_network_policy():
    default_render = subprocess.run(
        ["helm", "template", "rk", str(CHART_DIR), "--namespace", "reality-kernel"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "kind: NetworkPolicy" in default_render
    assert 'kubernetes.io/metadata.name: "reality-kernel"' in default_render
    assert "port: 9464" in default_render

    custom_ns = subprocess.run(
        [
            "helm",
            "template",
            "rk",
            str(CHART_DIR),
            "--namespace",
            "reality-kernel",
            "--set",
            "metrics.networkPolicy.fromNamespace=monitoring",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert 'kubernetes.io/metadata.name: "monitoring"' in custom_ns

    disabled = subprocess.run(
        [
            "helm",
            "template",
            "rk",
            str(CHART_DIR),
            "--set",
            "metrics.networkPolicy.enabled=false",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "kind: NetworkPolicy" not in disabled
