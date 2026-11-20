# FINDINGS 34: why the Executor's throttle reading is sometimes None (read-only, 2026-11-20)

Question: when does the Executor's canary range query return None, and is it window alignment, the rate() range versus the scrape interval, or a pod restart during the rollout? Nothing was changed; no fix is proposed here.

## What was measured
| Probe | Result | File |
|---|---|---|
| Executor's exact throttle and p99 queries replayed with `query_range` (5 s steps) over the part 7 heal and the F10 scripted run | no gaps at all in any window (39 of 39 and 27 of 27 steps) | `97_`, `98_` |
| The Executor's own `PrometheusMetricSource`, called 150 times at 1 Hz from inside the executor pod under traffic, three workloads | throttle None on 5, 10 and 8 of 150 calls (3 to 7 percent); p99 present every time; None came in runs of 2 to 4 consecutive seconds; every call took about 0.01 s (no timeouts); the Executor log shows no Prometheus warning | `100_` to `102_` |
| Same at idle (20 calls, two workloads) | no None (too few calls to say it cannot happen at idle) | `95_`, `96_` |
| Raw cAdvisor samples for dev/victim-app, 100 reads at 1 Hz | the newest `container_cpu_cfs_throttled_periods_total` sample is 6 to 23 s old; a new sample arrives irregularly every 5 to 15 s; the minimum number of samples in a 30 s range is 1; the Executor's query returned nothing on 4 of 100 reads, all when the newest sample was 15.9 s or older | `103_`, `105_` |
| Prometheus: scrape interval of the cAdvisor job | 5 s, one Prometheus replica | `92_` |

## Answer
1. **Range versus sample cadence (most likely cause, consistent with the data, not proven by a code-level trace).** The scrape interval is 5 s, but the cAdvisor throttle counters reach Prometheus as sparse, lagging samples (newest 6 to 23 s old, one new sample only every 5 to 15 s). A 30 s `rate()` range therefore sometimes holds fewer than two samples for every matching series, and `rate()` then returns no value, so the whole expression is empty and the Executor reports None. The p99 query reads the application's own histogram, which does not have this lag, so it is always present.
2. **Window alignment:** the read at the approval click and each canary read are single instants, so a read lands in a gap by chance (3 to 7 percent of reads here). One unlucky read at the click gave `metrics_before cpu_throttle_percent None` in the part 7 heal; one unlucky canary read gave `missing after patch` (window 2) in the F10 scripted run.
3. **Pod restart during the rollout:** not needed to produce None (it happened with no rollout). A rollout probably makes it likelier right after the patch, because the new pod's series start with no samples, but that was not isolated.

## Consequences for the demo
- A `missing after patch` rollback is the canary's fail-safe: it refuses to keep a change it cannot verify. It is not a sign the heal was bad.
- A None before reading makes the verdict depend on p99 alone, which is what happened in the kept heal of part 7.
- Combined with FINDINGS 28 (a before value of exactly 0.0), the canary's throttle input is unreliable in both directions.

## Limits
The age and count figures come from one workload (dev/victim-app) over 100 s; the in-pod tallies come from 150 s. I did not read Prometheus internals or the kubelet code, and I did not test a longer range (that would be a change). Rates quoted are observed on 2026-11-20 on this k3d cluster only.
