"""Evidence must never hold secret values.

1. Every tracked file under docs/kubeheal/ is clean: no Kubernetes Secret with data/stringData values, no value of a
   secret-like key, env var, bearer token, URL credential or private key (scripts/evidence_redact.py would change
   nothing), and no high-entropy key-like token.
2. The redactor used by the evidence scripts redacts those forms and keeps every other line unchanged.
3. The Grafana admin password lives in an untracked Secret, not in demo/k3d/values-monitoring.yaml.

Failure messages name the file, line and kind only; secret values are never printed. Test secrets are generated at
run time, so this file itself holds no secret-looking literal.
"""
import base64
import json
import random
import re
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import evidence_redact as er  # noqa: E402

R = er.REDACTED
high_entropy_key = er.high_entropy_key


# ------------------------------------------------------------------ tracked files under docs/kubeheal
def _tracked(prefix: str):
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", prefix], capture_output=True, check=True)
        return [ROOT / p for p in out.stdout.decode("utf-8").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):        # no git: every file on disk under the prefix
        return [p for p in (ROOT / prefix).rglob("*") if p.is_file()]


def _text(path: Path):
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def test_tracked_kubeheal_docs_hold_no_secret_values():
    files = _tracked("docs/kubeheal")
    assert files, "no tracked files found under docs/kubeheal"
    problems = []
    for path in files:
        text = _text(path)
        if text is None:
            continue
        rel = path.relative_to(ROOT).as_posix()
        problems += [f"{rel}:{n}: {kind}" for n, kind in er.check_findings(text)]
    assert not problems, ("secret values in tracked evidence (redact with scripts/evidence_redact.py --in-place):\n"
                          + "\n".join(problems))


def test_high_entropy_detector_catches_generated_keys_and_skips_hashes():
    rng = random.Random(20261202)          # seeded: the detector misses about 3 in 100,000 random keys, so no flakes
    alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    for _ in range(500):
        assert high_entropy_key(base64.b64encode(rng.randbytes(48)).decode())
        chart_style = "".join(rng.choice(alnum) for _ in range(64))               # randAlphaNum 64 | b64enc
        assert high_entropy_key(base64.b64encode(chart_style.encode()).decode())
        assert not high_entropy_key(rng.randbytes(32).hex())                       # sha256 / HMAC signature shape
    assert not high_entropy_key("docs/kubeheal/demo-evidence/live-test-2026-11-19/16-final-review")
    assert not high_entropy_key("/template/spec/containers/0/env/0/value/F8_SCRIPTED_CONFIG")


# ------------------------------------------------------------------ redactor behaviour
def _key(n=48):
    return base64.b64encode(secrets.token_bytes(n)).decode()


def _assert_redacted(text: str, values, kept_lines=()):
    out, hits = er.redact(text)
    for v in values:
        assert v not in out
    assert R in out and hits
    for line in kept_lines:
        assert line in out.splitlines()
    return out


def test_kubectl_yaml_secret_data_before_kind_is_redacted():
    k1, k2 = _key(), _key(16)
    text = (f"apiVersion: v1\ndata:\n  key: {k1}\n  other: \"{k2}\"\nkind: Secret\nmetadata:\n"
            f"  name: kubeheal-containment-hmac\n  namespace: kubeheal\ntype: Opaque\n")
    out = _assert_redacted(text, [k1, k2], ["kind: Secret", "  name: kubeheal-containment-hmac", "type: Opaque"])
    assert f'  key: "{R}"' in out.splitlines() and f'  other: "{R}"' in out.splitlines()


def test_helm_manifest_multi_document_keeps_other_documents():
    k = _key()
    text = ("---\n# Source: kubeheal/templates/containment-hmac-secret.yaml\napiVersion: v1\nkind: Secret\n"
            f"metadata:\n  name: kubeheal-containment-hmac\ntype: Opaque\ndata:\n  key: \"{k}\"\n\n---\n"
            "# Source: kubeheal/templates/kill-switch.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata:\n"
            "  name: kubeheal-mode\ndata:\n  mode: test\n")
    out = _assert_redacted(text, [k], ["  mode: test", "kind: ConfigMap", "# Source: kubeheal/templates/kill-switch.yaml"])
    assert out.count(R) == 1


def test_list_items_flow_style_and_block_scalars():
    a, b, c, d = _key(), _key(), _key(), _key()
    text = ("apiVersion: v1\nitems:\n- apiVersion: v1\n  data:\n    token: " + a + "\n  kind: Secret\n"
            "  metadata:\n    name: one\n- apiVersion: v1\n  data:\n    mode: test\n  kind: ConfigMap\n"
            "  metadata:\n    name: kubeheal-mode\n---\nkind: Secret\ndata: {password: " + b + "}\n---\n"
            "kind: Secret\nstringData:\n  config.yaml: |\n    user: admin\n    secret: " + c + "\n    other: " + d
            + "\nmetadata:\n  name: three\n")
    out = _assert_redacted(text, [a, b, c, d], ["    mode: test", "    name: kubeheal-mode", "  name: three"])
    assert f'data: {{password: "{R}"}}' in out


def test_kubectl_json_secret_and_last_applied_annotation():
    k = _key()
    applied = json.dumps({"apiVersion": "v1", "kind": "Secret", "data": {"key": k}, "metadata": {"name": "x"}})
    obj = {"apiVersion": "v1", "kind": "Secret", "data": {"key": k},
           "metadata": {"name": "x", "annotations": {"kubectl.kubernetes.io/last-applied-configuration": applied}}}
    text = json.dumps(obj, indent=2)
    out = _assert_redacted(text, [k], ['  "kind": "Secret",'])
    json.loads(out)                                                      # still valid JSON


def test_env_entries_env_dumps_and_helm_set_flags():
    p, t, g, s = _key(18), _key(24), _key(12), _key(12)
    text = ("        env:\n        - name: GRAFANA_ADMIN_PASSWORD\n          value: " + p + "\n"
            "        - name: REDIS_URL\n          value: \"redis://:$(REDIS_PASSWORD)@redis-master:6379\"\n"
            "        - name: CONTAIN_HMAC_KEY\n          valueFrom:\n            secretKeyRef:\n"
            "              name: kubeheal-containment-hmac\n              key: key\n"
            f"ADMIN_TOKEN={t}\nPATH=/usr/bin\nhelm upgrade --set grafana.adminPassword={g} --set replicas=2\n"
            f'{{"name": "API_TOKEN", "value": "{s}"}}\n')
    out = _assert_redacted(text, [p, t, g, s], ['          value: "redis://:$(REDIS_PASSWORD)@redis-master:6379"',
                                                "              name: kubeheal-containment-hmac", "PATH=/usr/bin"])
    assert "--set replicas=2" in out


def test_bearer_url_kubeconfig_and_private_key():
    tok, pw, ck = _key(30), _key(12), _key(40)
    begin, end = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
    text = (f"curl -H 'Authorization: Bearer {tok}' http://127.0.0.1:8500/api/approvals\n"
            f"REDIS=redis://default:{pw}@127.0.0.1:6379/0\n"
            f"users:\n- name: admin@k3d-kubeheal\n  user:\n    client-key-data: {ck}\n    token: {tok}\n"
            f"{begin}\n{_key(30)}\n{_key(30)}\n{end}\n")
    out = _assert_redacted(text, [tok, pw, ck], ["- name: admin@k3d-kubeheal"])
    assert "-----BEGIN " in out and "-----END " in out


def test_placeholders_and_non_secret_names_are_left_alone():
    text = ("Authorization: Bearer <admin-token>\nREDIS_URL=redis://:<password>@127.0.0.1:6379\n"
            "CONTAIN_HMAC_KEY=<secret-value> python scripts/thaw_pod.py\nsecret: secret/kubeheal-containment-hmac\n"
            "    secretName: kubeheal-containment-hmac\n  existingSecret: kubeheal-grafana-admin\n"
            "  passwordKey: admin-password\n  token: \"\"\n"
            "const token=Buffer.from(execFileSync('kubectl', []).trim(),'base64').toString('utf8');\n"
            "client = Minio(host, access_key=creds[\"access-key\"], secret_key=creds[\"secret-key\"])\n"
            "kind: Secret\ndata:\n  key: \"<redacted>\"\n")
    out, hits = er.redact(text)
    assert out == text and hits == []


def test_capture_subcommand_writes_redacted_output(tmp_path):
    k = _key()
    code = f"print('apiVersion: v1\\nkind: Secret\\ndata:\\n  key: {k}\\nmetadata:\\n  name: x')"
    target = tmp_path / "out" / "secret.yaml"
    rc = er.main(["capture", "--out", str(target), "--", sys.executable, "-c", code])
    assert rc == 0
    written = target.read_text(encoding="utf-8")
    assert k not in written and f'  key: "{R}"' in written and "  name: x" in written


def test_check_mode_reports_location_without_values(tmp_path, capsys):
    k = _key()
    f = tmp_path / "leak.yaml"
    f.write_text(f"kind: Secret\ndata:\n  key: {k}\n", encoding="utf-8")
    assert er.main(["--check", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "leak.yaml:3: secret-data" in out and k not in out
    assert er.main(["--in-place", str(f)]) == 0
    assert er.main(["--check", str(tmp_path)]) == 0


# ------------------------------------------------------------------ Grafana admin password (demo/k3d)
def test_grafana_admin_password_is_not_in_the_values_file():
    text = (ROOT / "demo" / "k3d" / "values-monitoring.yaml").read_text(encoding="utf-8")
    assert not re.search(r"(?im)^\s*adminPassword\s*:", text)
    assert er.findings(text) == []
    block = re.search(r"(?ms)^grafana:\n(.*?)(?=^\S)", text).group(1)
    assert re.search(r"(?m)^  admin:\n    existingSecret: kubeheal-grafana-admin\n", block)
    assert "userKey: admin-user" in block and "passwordKey: admin-password" in block


def test_up_ps1_creates_the_grafana_secret_with_a_crypto_random_password():
    up = (ROOT / "demo" / "k3d" / "up.ps1").read_text(encoding="utf-8")
    assert "RandomNumberGenerator" in up and "Get-Random" not in up
    assert re.search(r'Ensure-Secret\s+"kubeheal-grafana-admin"\s+@\{[^}]*admin-password[^}]*\}\s+-Namespace\s+"monitoring"', up)
    monitoring = up.index('if (Want "monitoring")')
    assert up.index('Ensure-Secret "kubeheal-grafana-admin"', monitoring) < up.index("Hc upgrade --install monitoring", monitoring)


def test_grafana_header_proxy_reads_the_new_secret():
    proxy = (ROOT / "docs" / "kubeheal" / "demo" / "grafana_header_proxy.py").read_text(encoding="utf-8")
    assert '"kubeheal-grafana-admin"' in proxy
