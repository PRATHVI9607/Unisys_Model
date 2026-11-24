# KubeHeal Demo Console

Run `python -u demo/console/demo_console.py` from the repository root on the Windows host, then open `http://127.0.0.1:18765/`. Use the repository Python environment when it is working; the launcher needs only the standard library. Keep the dashboard port-forward on `127.0.0.1:8500`. The console binds only to loopback and launches only the fixed D-5 runner. The runner checks test mode and restores its temporary configuration. The Security Agent rolls during replay.

The result is retained while the launcher is running, including after a page refresh. If cleanup cannot be verified, inspect the cluster before retrying. Never treat the queued Fusion action as a completed Executor result. The other segments link to dated recorded evidence; they do not start enforce windows or rebuild clusters.

Run `python -m pytest demo/console/test_demo_console.py tests/test_d5_replay_runner.py -q` for local fixtures. `browser_check.cjs` uses a separately installed Playwright package and Chrome to exercise fixture interactions and evidence links; it does not run the live scenario.
