#!/usr/bin/env bash
# Integration test ONLY for a disposable Ubuntu 24.04 VM with systemd and resolved.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
[[ ${EUID} == 0 && ${SENTINEL_TEST_DISPOSABLE:-} == yes ]] || {
    echo 'Run as root on a disposable VM with SENTINEL_TEST_DISPOSABLE=yes.' >&2; exit 1;
}
[[ ! -e /etc/systemd/system/sentinel.service && ! -e /var/lib/sentinel && ! -e /etc/sentinel ]] || {
    echo 'Refusing to touch an existing Sentinel installation.' >&2; exit 1;
}
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
install -m 0600 sentinel.json.example "$staging/config.json"
cat > "$staging/config.env" <<'ENV'
TELEGRAM_BOT_TOKEN=123:INVALID_INTEGRATION_TEST_TOKEN_ONLY
TELEGRAM_CHAT_IDS=123
TELEGRAM_USER_IDS=123
ENV
chmod 0600 "$staging/config.env"
./install.sh "$staging/config.json" "$staging/config.env"
main_pid=$(systemctl show sentinel --property=MainPID --value)
expected_uid=$(id -u sentinel-watchdog)
python3 - "$main_pid" "$expected_uid" <<'PY'
from pathlib import Path
import sys
status = dict(line.split(':', 1) for line in Path('/proc', sys.argv[1], 'status').read_text().splitlines())
assert all(int(x) == int(sys.argv[2]) for x in status['Uid'].split()), status['Uid']
assert int(status['CapEff'].strip(), 16) == 0, status['CapEff']
assert int(status['CapPrm'].strip(), 16) == 0, status['CapPrm']
assert status['NoNewPrivs'].strip() == '1'
print('Main UID, effective/permitted capabilities and no-new-privileges verified.')
PY
python3 -I /opt/sentinel/sentinel.py --health-check
systemd-analyze verify /etc/systemd/system/sentinel.service
# Exercise the installed host-check module without modifying host security configuration.
python3 -I - <<'PY_CHECKS'
import sys
sys.path.insert(0, '/opt/sentinel')
import sentinel_checks as checks
result = checks.HostChecks().sample()
assert result['health']['listeners_tools'] == 'ok', result['health']
assert result['baseline']['status'] == 'not approved', result['baseline']
assert isinstance(result['reboot_required'], bool)
assert 'sha256' in result['package_inventory'], result['package_inventory']
print('Installed host checks and missing-baseline reporting verified.')
PY_CHECKS
# Exercise a real cgroup, real FD walk and real kernel dumps. Close one of the
# sockets precisely after the first snapshot so attribution cannot rely on PID.
systemd-run --wait --pipe --collect --unit=sentinel-socket-test -p RuntimeMaxSec=45 \
    -p 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK' \
    -p 'CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_SETUID CAP_SETGID' \
    -p 'SystemCallFilter=~@mount @reboot @swap @module @raw-io @debug' \
    -p ProtectControlGroups=yes -p NoNewPrivileges=yes /usr/bin/python3 -I - <<'PY_SOCKET'
import json
import os
import socket
import subprocess
import sys
import time
from unittest.mock import patch
sys.path.insert(0, '/opt/sentinel')
import sentinel_checks as checks

unit = 'sentinel-socket-test.service'
assert checks.diag.process_service(checks.Path('/proc/self')) == unit
history = checks.UdpHistory()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as transient, \
     socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as stable:
    transient.bind(('127.0.0.1', 0))
    stable.bind(('::1', 0))
    port = transient.getsockname()[1]
    other = stable.getsockname()[1]
    scan = checks.scan_descriptors

    def race(sockets, boot=None):
        transient.close()
        return scan(sockets, boot)

    with patch.object(checks, 'scan_descriptors', side_effect=race):
        listeners, details, _ = checks.host_processes(history)
    lost = next(e for e in details if e['protocol'] == 'udp' and e['port'] == port)
    live = next(e for e in details if e['protocol'] == 'udp6' and e['port'] == other)
    assert lost['service'] == live['service'] == unit
    assert lost['socket_uid'] == os.getuid() and 'pid' not in lost and lost['transient']
    assert live['pid'] == os.getpid() and not live.get('transient')
    assert checks.listener_key(lost) not in listeners and checks.listener_key(live) in listeners
    history.poll()
    assert any(unit in line and f':{port} ' in line for line in history.recent)
    with patch.object(checks.diag, 'dump', side_effect=PermissionError()):
        _, details, _ = checks.host_processes()
    fallback = next(e for e in details if e['protocol'] == 'udp6' and e['port'] == other)
    assert fallback['source'] == 'proc' and unit in ' '.join(fallback['processes'])
    print('Live UDP/UDP6, transient service without PID, history and procfs fallback verified.')
# The fixture is alive only between the collector's first two full scans.
# Test its real scheduling and JSON transport without Telegram credentials.
def next_host(pipe):
    for line in pipe:
        envelope = json.loads(line)
        if envelope.get('kind') == 'snapshot':
            return envelope['data']['host']
    raise AssertionError('Collector stopped before snapshot')

with subprocess.Popen(['/usr/bin/python3', '-I', '/opt/sentinel/sentinel.py', '--collect'],
                      env={'LC_ALL': 'C', 'PATH': '/usr/bin:/usr/sbin'}, stdout=subprocess.PIPE) as worker:
    try:
        next_host(worker.stdout)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as brief:
            brief.bind(('127.0.0.1', 0))
            port = brief.getsockname()[1]
            time.sleep(2.5)
        host = next_host(worker.stdout)
        assert f'udp 127.0.0.1:{port}' not in host['listeners']
        assert any(unit in line and f':{port} ' in line for line in host['udp_history'])
        print('Between-scan UDP service identity verified through collector IPC.')
    finally:
        worker.terminate()
PY_SOCKET
# A stopped main loop must trigger the service watchdog, even if the root collector lives.
systemctl kill --kill-whom=main --signal=STOP sentinel
for attempt in $(seq 1 30); do
    sleep 5
    replacement=$(systemctl show sentinel --property=MainPID --value)
    if [[ "$replacement" != 0 && "$replacement" != "$main_pid" ]] && systemctl is-active --quiet sentinel && python3 -I /opt/sentinel/sentinel.py --health-check >/dev/null 2>&1; then
        break
    fi
done
[[ "$replacement" != 0 && "$replacement" != "$main_pid" ]] || { echo 'Watchdog restart failed'; exit 1; }
/opt/sentinel/uninstall.sh --yes
[[ ! -e /opt/sentinel && ! -e /etc/sentinel && ! -e /var/lib/sentinel && ! -e /run/sentinel ]]
! id sentinel-watchdog >/dev/null 2>&1
echo 'Linux integration passed: installation, unprivileged main, bad-token tolerance, watchdog restart, uninstall.'
