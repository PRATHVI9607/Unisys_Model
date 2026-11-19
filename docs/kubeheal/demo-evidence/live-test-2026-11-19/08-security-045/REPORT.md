# Why an idle victim-app scores 0.45 Security risk (read-only), 2026-11-19

Question (owner): which features or SHAP values drive the 0.45, what the model saw, and whether victim-app has something unusual (high-entropy binary or file pattern). No changes, no retraining.

What was done, all read-only: code reading; the shipped bundle `models/bundles/security` (`model_version security-5.0.0-c6fa12d8`, identical to the version string in the live Security events) scored offline on this machine; Redis reads; a file and entropy inventory inside the victim pods (reads only). No call to the live inference service, no write of any kind.

## Answer in one paragraph
**The 0.45 is not about victim-app.** All 21 workloads that have a live score hash in this cluster carry it, 0.4497 to 0.4500, including coredns, redis, Grafana, Traefik and the KubeHeal agents themselves (`30_live_score_hashes.txt`). It comes from the Security Agent's quiet path, which scores an eventless 60 s window (no Falco in this cluster, so zero syscall events) plus live `/proc` counters. For a window with 0 to 2 events the shipped Security Model answers `suspicious` with probability 0.9993 and 'suspicious' has a fixed class risk of 0.45 (`SECURITY_CLASS_RISK = [benign 0.05, suspicious 0.45, ransomware 0.95, exfiltration 0.85]`, risk = probabilities times class risk). Nothing about victim-app's files or binaries enters that score.

## Chain, with evidence
1. **Quiet path:** `agents/security_agent/agent.py` `_score_quiet_workloads_once` builds `security_features(v5_events=[], entropy=[], window_s, write_bytes, net_out)` for every indexed pod every cycle. Falco is absent (0 Falco pods or DaemonSets), so `v5_events` is empty. File entropy is not part of this call at all (the entropy list is `[]`), so a high-entropy file could not influence it.
2. **Model input** (`10_offline_repro.txt`): `n_events 0`, `events_per_s 0`, `unique_paths 0`, `unique_dirs 0`, `files_written_per_s 0`, `ransom_note 0`, `n_entropy_samples 0`, plus `write_bytes_per_s` and `net_out_bytes_per_s` from `/proc`; 35 of 45 feature slots missing (31 of the bundle's 40 declared features, because there are no events and so no fractions).
3. **Model output (offline, same bundle):** label `suspicious`, probabilities benign 0.0007, suspicious 0.9993, ransomware 0.000003, exfiltration 0.000008; risk 0.4497 (live shows 0.4500 to 0.4497, the small spread is the counters); conformal prediction set `['suspicious']`, not uncertain.
4. **TreeSHAP toward `suspicious`** (top five): `frac_write` (missing, no events) +7.52, `events_per_s` = 0 +1.58, `n_events` = 0 +1.55, `files_written_per_s` = 0 +1.19, `unique_dirs` = 0 minus 1.04. The write and read counters make no difference: zero counters, 2 KB written and 200 KB written all give the same answer (+8.04 for `frac_write` at the largest counters).
5. **Not a missing-value artifact:** setting every missing `frac_*` and `recent_*` feature to 0.0 instead of missing changes nothing (suspicious, 0.4496, `frac_write` +7.52 at value 0.0). The model reads "almost no events" itself as suspicious.

## How small a window flips it (`31_event_count_sweep.txt`, `20_offline_counterfactuals.txt`)
Event-count sweep, one file, open_r events, zero counters: 0, 1 and 2 events give `suspicious` (0.4497 to 0.4500); 3 events gives an empty prediction set (uncertain, risk 0.30); 5 to 15 events give `benign` but with an empty prediction set (risk 0.11 to 0.12); 20, 30 and 60 events give `benign` with a certain set (risk 0.054 to 0.061). A 28-event window of reads plus two log writes gives `benign` with an empty set (0.25, probability 0.24 on exfiltration); a 26-event window with six `creat` calls gives `benign` (0.05).

## Is anything unusual about victim-app? No
- Same score as every other workload in the cluster, with no events to distinguish it.
- Files (`32_victim_file_entropy.txt`, read in the running pods): dev has two files (`/app/app.py` 4.70 and `/app/requirements.txt` 4.52 bits per byte); prod has those two plus 22 plain-text records in `/data` at about 4.2. Entropy of 7.0 or more: none. Image: `python:3.11-slim`, uvicorn app, user 10001. Python packages were skipped in the scan.

## What this means for the live test
- With every idle pod standing at 0.45 (above the 0.4 ceilings), no health-only automatic patch can fire for any workload and no automatic baseline promotion or prod candidate can be proposed for any workload, not only victim-app (FINDINGS 17, 21, 27). Steps 8 and 10 therefore take the human path anyway, as agreed.
- It also means Fusion pairs every health event with a standing "suspicious" Security score, which is why the M2 test needed a scripted calm Security response (step 6).

## Limits of this investigation
- The v5 training data is not in this checkout (`training/` is absent). The bundle metadata says the `suspicious` and `exfiltration` classes are 100% synthetic and the benign class is lab data plus synthetic hard negatives (archive burst, atomic rename, dpkg install, git/npm, logrotate), all of which have events. I could not inspect the data, so "no idle windows in training" is an inference from the metadata and the model's behaviour, not a verified fact.
- Falco is absent here, so I cannot say what the quiet path sees on a cluster with Falco: an idle pod would also have zero or very few events, which suggests the same score, but that is not verified.
- The offline windows use synthetic events I built (Falco-style names `open_r`, `open_w`, `creat`); the sweep shows the shape of the model's behaviour, not a calibrated benign rate.
- The live feature vector was not captured; counters were varied over a plausible range instead and the output does not depend on them.
- Scripts: `offline_repro.py`, `offline_counterfactuals.py` (run with `PYTHONPATH=.` from the repo root).
