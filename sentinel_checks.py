"""Bounded read-only host checks. No commands or paths are accepted from Telegram."""
from collections import deque
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

import sentinel_sockets as diag

MAX_FILES = 512
MAX_FILE_BYTES = 2 * 1024 * 1024
BASELINE = Path('/etc/sentinel/baseline.json')
FIXED = ('/etc/ssh/sshd_config', '/etc/sudoers', '/etc/passwd', '/etc/group',
         '/etc/crontab', '/etc/default/ufw', '/etc/ufw/ufw.conf',
         '/etc/ufw/user.rules', '/etc/ufw/user6.rules', '/etc/ufw/before.rules',
         '/etc/ufw/before6.rules', '/etc/ufw/after.rules', '/etc/ufw/after6.rules',
         '/root/.ssh/authorized_keys', '/root/.ssh/authorized_keys2')
DIRECTORIES = ('/etc/ssh/sshd_config.d', '/etc/sudoers.d', '/etc/cron.d',
               '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly',
               '/var/spool/cron/crontabs', '/etc/systemd/system', '/etc/ufw')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def label(value):
    return re.sub(r'[\x00-\x1f\x7f]', '?', str(value))[:300]


def fingerprint(path, limit=MAX_FILE_BYTES):
    """Never follow file symlinks or open special devices; return hashes/metadata only."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {'missing': True}
    meta = {'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}
    if stat.S_ISLNK(info.st_mode):
        return dict(meta, link_sha256=hashlib.sha256(os.readlink(path).encode()).hexdigest())
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('Unsupported security file type')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > limit:
            raise ValueError('Unsupported/oversize security file')
        h = hashlib.sha256()
        size = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            size += len(block)
            if size > limit:
                raise ValueError('File grew beyond limit')
            h.update(block)
        after = os.fstat(fd)
        if (opened.st_ino, opened.st_size, opened.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError('File changed during hashing')
        return {'mode': stat.S_IMODE(opened.st_mode), 'uid': opened.st_uid,
                'gid': opened.st_gid, 'sha256': h.hexdigest()}
    finally:
        os.close(fd)


def security_files():
    paths = {Path(x) for x in FIXED}
    # Known public SSH authorization files only. Never read private keys or Gunbot config.
    home = Path('/home')
    if home.exists():
        for entry in home.iterdir():
            if entry.is_dir() and not entry.is_symlink():
                paths.update(entry / '.ssh' / name for name in ('authorized_keys', 'authorized_keys2'))
            if len(paths) > MAX_FILES:
                raise ValueError('Security inventory limit exceeded')
    for directory in DIRECTORIES:
        base = Path(directory)
        if base.is_symlink():
            paths.add(base)
            continue
        if not base.exists():
            paths.add(base)
            continue
        def walk_error(error):
            raise error
        for root, dirs, files in os.walk(base, followlinks=False, onerror=walk_error):
            if len(Path(root).relative_to(base).parts) > 4:
                raise ValueError('Security directory depth exceeded')
            for name in list(dirs):
                child = Path(root) / name
                if child.is_symlink():
                    paths.add(child)
                    dirs.remove(name)
            paths.update(Path(root) / name for name in files)
            if len(paths) > MAX_FILES:
                raise ValueError('Security inventory limit exceeded')
    result, total = {}, 0
    for path in sorted(paths):
        # Refuse traversing a symlinked .ssh or parent directory to another secret location.
        if any(parent.is_symlink() for parent in path.parents if parent != Path('/')):
            result[str(path)] = {'parent_symlink': True}
            continue
        value = fingerprint(path)
        total += path.lstat().st_size if path.exists() and not path.is_symlink() else 0
        if total > 16 * 1024 * 1024:
            raise ValueError('Security inventory byte limit exceeded')
        result[str(path)] = value
    return result


def endpoint(raw):
    address, port = raw.split(':')
    data = bytes.fromhex(address)
    data = b''.join(data[i:i + 4][::-1] for i in range(0, len(data), 4))
    return str(ipaddress.ip_address(data)), int(port, 16)


def tool_name(comm, process):
    name = comm.split(' ')[0]
    if name in ('apt', 'apt-get', 'dpkg', 'curl', 'wget', 'npm', 'npx', 'pip', 'pip3'):
        return name
    if not re.fullmatch(r'python[0-9.]*|node|nodejs', comm):
        return None
    # Read only the interpreter and module/script selector. Never read URL/command arguments.
    tokens = []
    with (process / 'cmdline').open('rb') as file:
        for _ in range(3):
            token = bytearray()
            while len(token) < 512:
                byte = file.read(1)
                if not byte or byte == b'\0':
                    break
                token.extend(byte)
            tokens.append(bytes(token))
            if len(tokens) == 2:
                script = os.path.basename(tokens[1])
                if comm in ('node', 'nodejs'):
                    return 'npm' if script in (b'npm-cli.js', b'npx-cli.js') else None
                if tokens[1] != b'-m':
                    return 'pip' if re.fullmatch(rb'pip[0-9.]*', script) else None
            if len(tokens) == 3:
                return 'pip' if tokens[2] == b'pip' else None
    return None


class ProcessInspectionError(PermissionError):
    """A fixed operation and numeric proc identifiers; no raw exception text."""

    def __init__(self, error, operation, pid, fd=None):
        super().__init__(error.errno, 'Process inspection denied')
        self.context = f'{operation}; PID {int(pid)}'
        if fd is not None:
            self.context += f'; FD {int(fd)}'


def process_link(process, fd):
    try:
        return os.readlink(fd)
    except PermissionError:
        # Linux proc_pid_readlink can return EACCES when its task has exited
        # after lookup. Only tolerate a positively confirmed disappearance.
        try:
            process.stat()
        except (FileNotFoundError, ProcessLookupError):
            raise ProcessLookupError('Process exited during fd inspection') from None
        except OSError:
            pass  # An inconclusive recheck must not hide the original denial.
        raise


def proc_sockets():
    sockets = {}
    for proto in ('tcp', 'tcp6', 'udp', 'udp6'):
        table = Path('/proc/net') / proto
        if proto.endswith('6') and not table.exists():
            continue
        with table.open() as file:
            if not next(file, None):
                raise ValueError('Incomplete socket table')
            for line in file:
                row = line.split()
                ip, port = endpoint(row[1])
                if row[3] == ('07' if proto.startswith('udp') else '0A') and port:
                    sockets[row[9]] = {'protocol': proto, 'ip': ip, 'port': port,
                                       'socket_uid': int(row[7]), 'owners': []}
                    if len(sockets) > 512:
                        raise ValueError('Listener limit exceeded')
    return sockets


def scan_descriptors(sockets, boot=None):
    """Match only the sampled inodes. Tool observations belong to the first pass."""
    tools, scanned = {}, 0
    for process in Path('/proc').iterdir():
        if not process.name.isdigit():
            continue
        operation, fd_number = 'read process name', None
        try:
            comm = (process / 'comm').read_text().strip()
            operation = 'stat process'
            uid = process.stat().st_uid
            operation = 'read tool selector'
            found = tool_name(comm, process) if boot else None
            service = None
            if found:
                operation = 'read process start time'
                start = (process / 'stat').read_text().rsplit(')', 1)[1].split()[19]
                tools[boot + ':' + process.name + ':' + start] = {'tool': found, 'pid': int(process.name), 'uid': uid}
                if len(tools) > 256:
                    raise ValueError('Tool process limit exceeded')
            operation = 'list process descriptors'
            for fd in (process / 'fd').iterdir():
                operation, fd_number = 'read descriptor link', fd.name
                try:
                    target = process_link(process, fd)
                    inode = target[8:-1] if target.startswith('socket:[') else None
                    if inode in sockets:
                        owner = label(comm) + ' uid=' + str(uid)
                        entry = sockets[inode]
                        if owner not in entry['owners']:
                            entry['owners'].append(owner)
                        entry['pid'] = int(process.name)
                        if service is None:
                            service = diag.process_service(process) or ''
                        detail = f'{label(comm)} PID {process.name} UID {uid}'
                        if service and service != entry.get('service'):
                            entry['process_service'] = service
                            detail += f' (process service {service})'
                        if detail not in entry.setdefault('processes', []):
                            entry['processes'].append(detail)
                    scanned += 1
                    if scanned > 100000:
                        raise ValueError('FD inspection limit exceeded')
                except FileNotFoundError:
                    pass
                operation, fd_number = 'list process descriptors', None
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError as error:
            raise ProcessInspectionError(error, operation, process.name, fd_number) from None
    return tools


def listener_key(entry):
    return f"{entry['protocol']} {entry['ip']}:{entry['port']}"


def identify_services(sockets, units):
    # Resolve by socket cgroup even when there are no userspace FDs left.
    if any(e.get('cgroup') and e['cgroup'] not in units for e in sockets.values()):
        units.update(diag.service_index())
    for entry in sockets.values():
        service = units.get(entry.get('cgroup'))
        if service:
            entry['service'] = service


def recheck(sockets, read, units):
    """A single second dump for all UDP and unidentified sockets, never per port."""
    targets = {i: e for i, e in sockets.items() if not e['owners'] or e['protocol'].startswith('udp')}
    if not targets:
        return
    try:
        current = read()
    except (OSError, ValueError, IndexError):
        for entry in targets.values():
            entry['recheck_failed'] = True
        return  # Inconclusive is not evidence of disappearance.
    retry = {}
    changed = set()
    for inode, entry in targets.items():
        other = current.get(inode)
        if not other or any(entry.get(k) != other.get(k) for k in
                            ('cookie', 'protocol', 'ip', 'port', 'socket_uid', 'cgroup')):
            entry['transient'] = True
            changed.add(listener_key(entry))
            if other:
                # An FD matched by inode alone may belong to the replacement.
                entry.pop('pid', None)
                entry.pop('processes', None)
                entry.pop('process_service', None)
                entry['owners'] = []
        elif not entry['owners']:
            retry[inode] = entry
    # A replacement on the same port must neither inherit old evidence nor
    # generate a false removal. Keep the old observation in the history.
    for inode, entry in current.items():
        if listener_key(entry) in changed and (inode not in sockets or sockets[inode].get('transient')):
            retry[inode] = entry
            sockets['replacement:' + inode] = entry
    if retry:
        identify_services(retry, units)
        scan_descriptors(retry)


def owner_evidence(entry):
    """Keep the socket creator separate from any current FD holders."""
    service = entry.get('service')
    socket = f"Socket UID {entry['socket_uid']}"
    if service:
        socket = f'{service} · {socket}'
    processes = entry.get('processes') or ['Process and PID unavailable']
    if not service and not entry.get('process_service'):
        socket += ' · service unavailable'
    if entry.get('recheck_failed'):
        socket += ' · recheck unavailable'
    # Each evidence line must fit the existing baseline schema. Keep long unit
    # names intact by separating the socket evidence from descriptor holders.
    return [socket[:320]] + [detail[:320] for detail in processes]


def host_processes(history=None):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    units = diag.service_index()
    read = diag.dump
    try:
        sockets = read()
    except (OSError, ValueError):
        read = proc_sockets
        sockets = read()
        if history is not None:
            history.unavailable = True
    identify_services(sockets, units)
    tools = scan_descriptors(sockets, boot)
    recheck(sockets, read, units)
    if history is not None and read is not proc_sockets:
        history.update(sockets, units)
    listeners, display = {}, []
    for entry in sockets.values():
        entry.pop('cookie', None)
        entry.pop('cgroup', None)
        entry['processes'] = owner_evidence(entry)
        entry['source'] = 'proc' if read is proc_sockets else 'diag'
        display.append(entry)
        if not entry.get('transient'):
            owners = listeners.setdefault(listener_key(entry), [])
            owners.extend(x for x in entry['owners'] if x not in owners)
    return {k: sorted(v) for k, v in listeners.items()}, display, tools


def listener_processes(details, transient=False):
    result = {}
    for entry in details:
        if entry.get('transient', False) == transient:
            result.setdefault(listener_key(entry), []).extend(entry.get('processes', []))
    return {key: list(dict.fromkeys(owners)) for key, owners in result.items()}


def inventory_digest(value):
    # PID observations are useful evidence, not stable identity or baseline drift.
    if isinstance(value, dict) and 'listener_processes' in value:
        value = {key: val for key, val in value.items() if key != 'listener_processes'}
    return digest(value)


def inventory():
    listeners, details, _ = host_processes()
    return {'files': security_files(), 'listeners': listeners,
            'listener_processes': listener_processes(details)}


def baseline_compare(current):
    if not BASELINE.exists():
        return {'status': 'not approved', 'digest': inventory_digest(current), 'changes': []}
    if BASELINE.is_symlink() or BASELINE.stat().st_uid != 0 or BASELINE.stat().st_mode & 0o022 or BASELINE.stat().st_size > 1024 * 1024:
        raise ValueError('Unsafe baseline file')
    expected = json.loads(BASELINE.read_text())
    if expected.get('digest') != inventory_digest(expected.get('inventory')):
        raise ValueError('Baseline checksum mismatch')
    return compare_inventory(current, expected)


def compare_inventory(current, expected):
    changes = []
    for kind in ('files', 'listeners'):
        old, new = expected['inventory'][kind], current[kind]
        for key in sorted(old.keys() | new.keys()):
            if old.get(key) != new.get(key):
                changes.append({'kind': kind, 'name': key, 'fingerprint': digest(new.get(key)),
                                'before': old.get(key), 'after': new.get(key),
                                'previous_processes': expected['inventory'].get('listener_processes', {}).get(key, []),
                                'current_processes': current.get('listener_processes', {}).get(key, []),
                                'change': 'added' if key not in old else 'removed' if key not in new else 'changed'})
    return {'status': 'drift' if changes else 'matches approved baseline', 'digest': inventory_digest(current),
            'expected_digest': expected['digest'], 'changes': changes[:1024], 'changes_complete': len(changes) <= 1024}


def filesystem_usage(paths):
    result = {}
    for path in paths:
        try:
            data = os.statvfs(path)
            result[path] = {'disk': 100 * (data.f_blocks - data.f_bfree) / data.f_blocks if data.f_blocks else 0,
                            'inodes': 100 * (data.f_files - data.f_ffree) / data.f_files if data.f_files else None}
        except OSError:
            result[path] = {'error': 'Filesystem unavailable'}
    return result


def system_status():
    result = {'reboot_required': Path('/run/reboot-required').exists(), 'clock_sync': 'unknown'}
    try:
        response = subprocess.run(['/usr/bin/timedatectl', 'show', '--property=NTPSynchronized', '--value'],
                                  capture_output=True, text=True, timeout=3,
                                  env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'})
        if response.returncode == 0 and response.stdout.strip() in ('yes', 'no'):
            result['clock_sync'] = response.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return result


class PackageLog:
    """Observe new dpkg action records, bounded per read. Never parse shell history."""
    def __init__(self, path=Path('/var/log/dpkg.log')):
        self.path, self.identity, self.offset = path, None, 0
        self.initialized = False

    def read(self):
        info = self.path.stat()
        identity = (info.st_dev, info.st_ino)
        if not self.initialized:
            self.identity, self.offset, self.initialized = identity, info.st_size, True
            return []
        if identity != self.identity or info.st_size < self.offset:
            self.identity, self.offset = identity, 0
        results = []
        with self.path.open('rb') as file:
            file.seek(self.offset)
            for _ in range(128):
                line = file.readline(4096)
                if len(line) == 4096 and not line.endswith(b'\n'):
                    self.offset = file.tell()
                    raise ValueError('Oversize dpkg log record; inspection incomplete')
                if not line or not line.endswith(b'\n'):
                    break
                self.offset = file.tell()
                match = re.fullmatch(rb'([0-9-]+) ([0-9:]+) (install|upgrade|remove|purge) ([a-zA-Z0-9.+:-]+) [^\n]{1,1024}\n', line)
                if match:
                    results.append({'action': match[3].decode(), 'package': match[4].decode(),
                                    'id': f'{identity[1]}:{self.offset}'})
        return results


SAFE_FAILURES = {
    'Unsupported security file type', 'Unsupported/oversize security file',
    'File grew beyond limit', 'File changed during hashing',
    'Security inventory limit exceeded', 'Security directory depth exceeded',
    'Security inventory byte limit exceeded', 'Listener limit exceeded',
    'Tool process limit exceeded', 'FD inspection limit exceeded',
    'Unsafe baseline file', 'Baseline checksum mismatch',
    'Oversize dpkg log record; inspection incomplete',
}


def failure_reason(error):
    """Fixed explanations and numeric proc context; never paths or raw text."""
    if type(error) is ValueError and len(error.args) == 1 and isinstance(error.args[0], str) and error.args[0] in SAFE_FAILURES:
        return error.args[0]
    if isinstance(error, PermissionError):
        reason = 'Permission denied during inspection'
    elif isinstance(error, FileNotFoundError):
        reason = 'File disappeared or required file is missing'
    elif isinstance(error, ProcessLookupError):
        reason = 'Process exited during inspection'
    elif isinstance(error, OSError):
        reason = 'Operating-system read failed'
    elif isinstance(error, (ValueError, IndexError, KeyError, TypeError)):
        reason = 'Unexpected or invalid inspection data'
    else:
        reason = 'Inspection failed'
    number = getattr(error, 'errno', None)
    context = '; ' + error.context if isinstance(error, ProcessInspectionError) else ''
    return reason + (f' (errno {number})' if type(number) is int else '') + context


class UdpHistory:
    """Supplement full scans without doing a new FD walk or alerting every second."""
    def __init__(self):
        self.units = {}
        self.active = {}
        self.recent = deque(maxlen=32)
        self.next_poll = 0
        self.unavailable = True

    def poll(self):
        now = time.monotonic()
        if now < self.next_poll:
            return
        self.next_poll = now + 1
        try:
            sockets = diag.dump(udp_only=True)
        except (OSError, ValueError):
            self.unavailable = True
            self.next_poll = now + 10
            return
        identify_services(sockets, self.units)
        self.update(sockets, self.units)

    def update(self, sockets, units):
        self.units = units
        self.unavailable = False
        current = {}
        observed = time.strftime('%d %b %H:%M:%S', time.gmtime())
        for entry in sockets.values():
            if not entry['protocol'].startswith('udp'):
                continue
            key = (entry['cookie'], listener_key(entry), entry['socket_uid'], entry.get('cgroup'))
            previous = self.active.get(key, {})
            service = entry.get('service') or previous.get('service')
            if service:
                entry['service'] = service
            holder = entry.get('process_service') or previous.get('holder')
            current[key] = dict(service=service, holder=holder, uid=entry['socket_uid'], at=observed)
        for key, item in self.active.items():
            if key not in current:
                service = item['service'] or (f"process service {item['holder']}" if item['holder'] else 'service unavailable')
                self.recent.appendleft(f"{item['at']} · {key[1]} · {service} · Socket UID {item['uid']}")
        self.active = current


class HostChecks:
    def __init__(self):
        self.packages = PackageLog()
        self.udp = UdpHistory()
        self.next_slow = 0
        self.slow = {}

    def sample(self):
        result = {'health': {}, 'errors': {}}
        try:
            listeners, display, tools = host_processes(self.udp)
            result.update(listeners=listeners, listener_details=display, tools=tools)
            result['health']['listeners_tools'] = 'ok'
            if display and display[0].get('source') == 'proc':
                result['health']['listeners_tools'] = 'ok (procfs fallback, socket cgroups unavailable)'
            if any(e.get('recheck_failed') for e in display):
                result['health']['listeners_tools'] += ' (socket recheck unavailable)'
        except (OSError, ValueError, IndexError) as error:
            listeners = None
            result['health']['listeners_tools'] = 'unavailable'
            result['errors']['listeners_tools'] = failure_reason(error)
        result.update(udp_history=list(self.udp.recent), udp_unavailable=self.udp.unavailable)
        try:
            result['packages'] = self.packages.read()
            result['health']['package_log'] = 'ok'
        except (OSError, ValueError) as error:
            result['health']['package_log'] = 'unavailable'
            result['errors']['package_log'] = failure_reason(error)
        if time.monotonic() >= self.next_slow:
            self.slow = system_status()
            try:
                self.slow['package_inventory'] = fingerprint(Path('/var/lib/dpkg/status'), 32 * 1024 * 1024)
            except (OSError, ValueError) as error:
                self.slow['package_inventory'] = {'error': failure_reason(error)}
            try:
                self.slow['files'] = security_files()
                self.slow['inventory_at'] = time.time()
            except (OSError, ValueError) as error:
                self.slow['file_error'] = failure_reason(error)
            self.next_slow = time.monotonic() + 60
        result.update({k: v for k, v in self.slow.items() if k != 'files'})
        package = self.slow.get('package_inventory', {})
        result['health']['package_inventory'] = 'ok' if 'sha256' in package else 'unavailable'
        if 'sha256' not in package:
            result['errors']['package_inventory'] = package.get('error', 'Inventory unavailable')
        files_ok = 'files' in self.slow
        result['health']['security_files'] = 'ok (hashed every 60s)' if files_ok else 'unavailable'
        if not files_ok:
            result['errors']['security_files'] = self.slow.get('file_error', 'Security inventory incomplete')
        if listeners is None or not files_ok:
            missing = ', '.join(name for name, ready in (('listener inventory', listeners is not None), ('security file inventory', files_ok)) if not ready)
            result['baseline'] = {'status': 'unavailable', 'changes': []}
            result['health']['baseline'] = 'blocked (requires ' + missing + ')'
        else:
            try:
                result['baseline_inventory'] = {'files': self.slow['files'], 'listeners': listeners,
                                                'listener_processes': listener_processes(display)}
                result['baseline'] = baseline_compare(result['baseline_inventory'])
                result['health']['baseline'] = 'ok'
            except (OSError, ValueError, KeyError, TypeError) as error:
                result['baseline'] = {'status': 'unavailable', 'changes': []}
                result['health']['baseline'] = 'unavailable'
                result['errors']['baseline'] = failure_reason(error)
        return result
