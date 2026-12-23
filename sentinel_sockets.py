"""Read-only Linux socket diagnostics. No packet data or remote addresses retained."""
from collections import deque
import ipaddress
import os
import re
import socket
import struct
import time

# Linux UAPI: netlink.h, sock_diag.h and inet_diag.h. Native-endian headers,
# network-endian inet_diag_sockid addresses and ports.
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
INET_DIAG_CGROUP_ID = 21
NLMSG_DONE = 3
NLM_F_DUMP_INTR = 0x10
HEADER = struct.Struct('=IHHII')
UNIT = re.compile(r'(?:[A-Za-z0-9_.:@-]|\\x[0-9a-fA-F]{2})+\.service')


def unit_name(path):
    """Keep only the nearest service. A session scope is not a service."""
    for part in reversed(path.split('/')):
        if part.endswith(('.service', '.scope')):
            return part if len(part) <= 255 and UNIT.fullmatch(part) else None
    return None


def process_service(process):
    try:
        with (process / 'cgroup').open('rb') as file:
            for line in file.read(8192).splitlines():
                if line.startswith(b'0::/'):
                    return unit_name(line[3:].decode('ascii', 'replace'))
    except OSError:
        pass  # A process can disappear even after we matched its descriptor.
    return None


def service_index(root='/sys/fs/cgroup'):
    """Map cgroup v2 inode IDs before sockets or their creating tasks vanish."""
    units = {}
    todo = deque([(root, None, 0)])
    remaining = 4096
    while todo and remaining:
        path, parent, depth = todo.popleft()
        try:
            with os.scandir(path) as children:
                for child in children:
                    if not child.is_dir(follow_symlinks=False):
                        continue
                    name = child.name
                    unit = unit_name(name) if name.endswith(('.service', '.scope')) else parent
                    units[child.inode()] = unit
                    if depth < 15:
                        todo.append((child.path, unit, depth + 1))
                    remaining -= 1
                    if not remaining:
                        break
        except OSError:
            continue
    return units


def decode(body, family, state):
    # inet_diag_msg has a 72-byte fixed prefix followed by aligned attributes.
    if len(body) < 72 or body[0] != family:
        raise ValueError('Invalid socket diagnostic')
    if body[1] != state:
        return None
    port = struct.unpack_from('!H', body, 4)[0]
    if not port:
        return None
    ip = str(ipaddress.ip_address(body[8:12 if family == socket.AF_INET else 24]))
    uid, inode = struct.unpack_from('=II', body, 64)
    cookie = struct.unpack_from('=Q', body, 44)[0]
    cgroup = None
    offset = 72
    while offset < len(body):
        if offset + 4 > len(body):
            raise ValueError('Incomplete socket attribute')
        length, kind = struct.unpack_from('=HH', body, offset)
        if length < 4 or offset + length > len(body):
            raise ValueError('Invalid socket attribute')
        if kind == INET_DIAG_CGROUP_ID:
            if length != 12:
                raise ValueError('Invalid socket cgroup')
            cgroup = struct.unpack_from('=Q', body, offset + 4)[0]
        offset += (length + 3) & ~3
    return str(inode), dict(ip=ip, port=port, socket_uid=uid, cookie=cookie, cgroup=cgroup, owners=[])


def dump(udp_only=False):
    """Read complete, bounded dumps only. Caller falls back to procfs on error."""
    if not hasattr(socket, 'AF_NETLINK'):
        raise OSError('Socket diagnostics unavailable')
    entries = {}
    deadline = time.monotonic() + 1
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as sock:
        protocols = ('udp', 'udp6') if udp_only else ('udp', 'udp6', 'tcp', 'tcp6')
        for seq, name in enumerate(protocols, 1):
            family = socket.AF_INET6 if name.endswith('6') else socket.AF_INET
            proto, state = (socket.IPPROTO_UDP, 7) if name.startswith('udp') else (socket.IPPROTO_TCP, 10)
            # inet_diag_req_v2: unconnected UDP or listening TCP, all addresses.
            query = struct.pack('=BBBBI48x', family, proto, 0, 0, 1 << state)
            request = HEADER.pack(HEADER.size + len(query), SOCK_DIAG_BY_FAMILY, 0x301, seq, 0)
            sock.sendto(request + query, (0, 0))
            done = False
            while not done:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                sock.settimeout(remaining)
                data, _, flags, peer = sock.recvmsg(65536)
                if not data or flags & socket.MSG_TRUNC or peer[0] != 0:
                    raise ValueError('Incomplete socket dump')
                pos = 0
                while pos < len(data):
                    if pos + HEADER.size > len(data):
                        raise ValueError('Incomplete socket header')
                    size, kind, flags, sequence, _ = HEADER.unpack_from(data, pos)
                    if (size < HEADER.size or pos + size > len(data) or sequence != seq
                            or flags & NLM_F_DUMP_INTR or done):
                        raise ValueError('Invalid socket dump')
                    body = data[pos + HEADER.size:pos + size]
                    pos += (size + 3) & ~3
                    if kind == NLMSG_DONE:
                        if body and body[:4] != bytes(4):
                            raise ValueError('Socket dump failed')
                        done = True
                        continue
                    if kind != SOCK_DIAG_BY_FAMILY:
                        raise ValueError('Socket diagnostics unavailable')
                    item = decode(body, family, state)
                    if item:
                        inode, entry = item
                        if inode == '0' or inode in entries or len(entries) >= 512:
                            raise ValueError('Incomplete socket inventory')
                        entries[inode] = dict(entry, protocol=name)
    return entries
