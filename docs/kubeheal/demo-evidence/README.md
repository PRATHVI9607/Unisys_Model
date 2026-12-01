# Demo evidence

Save dated raw output and screenshots in feature subdirectories `F2` through `F11`. Record the machine, k3d context, command, actual result, elapsed time, and deviations. Mark unrun measurements `not measured`. Redact tokens, Secret contents, and credentials. A screenshot alone does not replace raw command output for measured results.

## Capturing output without secrets

Never redirect `helm get manifest`, `kubectl get ... -o yaml|json`, environment dumps or pod logs straight into this folder. The chart renders Secrets (for example `kubeheal-containment-hmac`) into the Helm manifest, so a raw capture holds the key. Capture through the redactor instead; it replaces every Secret `data`/`stringData` value, secret-named keys and env values, bearer tokens, URL credentials and private keys with `<redacted>` and keeps the rest of the output:

```
python scripts/evidence_redact.py capture --out docs/kubeheal/demo-evidence/<dir>/<file> -- helm --kube-context k3d-kubeheal get manifest kubeheal -n kubeheal
kubectl --context k3d-kubeheal -n kubeheal get daemonset security-agent -o yaml | python scripts/evidence_redact.py > <file>
python scripts/evidence_redact.py --check docs/kubeheal        # exit 1 and file:line:kind if anything is left
```

`tests/test_evidence_secrets.py` fails if a tracked file under `docs/kubeheal/` still holds a secret value or a high-entropy key. Before any push, run `python scripts/check_before_push.py` (gitleaks on the unpushed commits plus this check).

The 2026-11-19 Helm manifest capture `live-test-2026-11-19/00-preflight/21_helm_rev17_manifest.yaml` held the containment HMAC key in plain text. The unpushed history was rewritten on 2026-12-02 so the value reads `<redacted>`, and the key was marked for rotation.
