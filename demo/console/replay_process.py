"""Expose safe progress milestones from the existing D-5 runner's actual kubectl calls."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import d5_replay_runner as runner

phase = None


def tracked(*args, **kwargs):
    global phase
    command = ' '.join(args[:6])
    next_phase = None
    if 'get configmap kubeheal-mode' in command:
        next_phase = 'Checking test mode'
    elif 'get pods -l' in command and 'victim-app' in ' '.join(args):
        next_phase = 'Selecting the watched victim workload'
    elif 'create configmap' in command or 'create -f' in command:
        next_phase = 'Preparing the synthetic trace'
    elif 'patch daemonset security-agent' in command:
        next_phase = 'Updating Security Agent replay configuration'
    elif 'rollout status daemonset/security-agent' in command:
        next_phase = 'Waiting for Security Agent rollout'
    elif 'exec' in args:
        next_phase = 'Waiting for Security event and Fusion decision'
    elif 'delete configmap' in command:
        next_phase = 'Removing the temporary replay fixture'
    if next_phase and next_phase != phase:
        phase = next_phase
        print('MILESTONE: ' + phase, flush=True)
    return runner._kubectl(*args, **kwargs)


if __name__ == '__main__':
    try:
        runner.run(kubectl=tracked, timeout_s=120)
    except Exception as exc:
        # Exception text can contain Kubernetes output or secrets; classify it without forwarding it.
        message = str(exc)
        if 'cleanup failed' in message:
            reason = 'Cleanup failed; inspect the Security Agent configuration and replay ConfigMap before retrying.'
        elif 'deadline' in message or 'timed out' in message:
            reason = 'Runner deadline reached; check the last milestone and cleanup state before retrying.'
        elif 'unless kubeheal-mode is already test' in message:
            reason = 'Preflight refused: kill switch is not test.'
        elif 'expected one Running prod victim-app pod' in message:
            reason = 'Preflight refused: expected exactly one running prod victim-app pod.'
        elif 'FALCO_MODE is auto' in message:
            reason = 'Preflight refused: Security Agent is not in auto mode.'
        else:
            reason = 'Runner failed during ' + (phase or 'preflight') + '; inspect cluster state before retrying.'
        print('FAILURE: ' + reason, flush=True)
        sys.exit(1)
