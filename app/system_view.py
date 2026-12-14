"""Human-readable presentation of saved audit observations."""

import json, re


def gib(value, unit=1):
    try:
        if value is None or float(value) < 0:
            return None
        return f'{float(value)*unit/(1024**3):.2f} ГиБ'
    except (ValueError, TypeError):
        return None


def present(details):
    try:
        data = json.loads(details) if isinstance(details, str) else details
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    system = data.get('system') or {}
    if not isinstance(system, dict):
        return {}
    memory = gib(system.get('memory_bytes')) or gib(system.get('MEMORY_KB'), 1024)
    disks = []
    for disk in system.get('disks') or []:
        if isinstance(disk, dict):
            disks.append(
                {
                    'name': disk.get('DeviceID') or disk.get('device') or 'Диск',
                    'total': gib(disk.get('Size')),
                    'free': gib(disk.get('FreeSpace')),
                }
            )
    if not disks and system.get('disk_total_bytes') is not None:
        disks.append(
            {
                'name': 'C:',
                'total': gib(system.get('disk_total_bytes')),
                'free': gib(system.get('disk_free_bytes')),
            }
        )
    if not disks and system.get('DISK'):
        raw = str(system['DISK'])
        match = re.fullmatch(r'(\d+) KB total, (\d+) KB free', raw)
        disks.append(
            {
                'name': '/',
                'total': gib(match.group(1), 1024),
                'free': gib(match.group(2), 1024),
            }
            if match
            else {'name': '/', 'description': raw}
        )
    return {
        'hostname': system.get('hostname') or system.get('HOST'),
        'os': system.get('os') or system.get('KERNEL'),
        'cpu': system.get('cpu') or system.get('CPU'),
        'memory': memory,
        'disks': disks,
    }


def os_family(system):
    value = str(system.get('os') or '').lower()
    if 'windows' in value:
        return 'windows'
    if any(x in value for x in ('linux', 'ubuntu', 'debian', 'centos', 'red hat')):
        return 'linux'
    return None
