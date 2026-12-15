"""Read-only bounded collection for an explicitly selected asset."""

import base64, hashlib, json, socket, subprocess, time

LINUX_COMMAND = r'''LC_ALL=C; printf 'HOST\t'; hostname; printf 'KERNEL\t'; uname -sr; printf 'CPU\t'; (grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- || uname -m); printf 'MEMORY_KB\t'; awk '/MemTotal/ {print $2}' /proc/meminfo; printf 'DISK\t'; df -Pk / | awk 'NR==2 {print $2 " KB total, " $4 " KB free"}'; if [ -r /etc/os-release ]; then . /etc/os-release; if [ -n "$ID" ] && [ -n "$VERSION_ID" ]; then printf 'PLATFORM\t%s:%s\n' "$ID" "$VERSION_ID"; fi; fi; if command -v dpkg-query >/dev/null 2>&1; then pkg_file=$(mktemp) || exit 1; trap 'rm -f "$pkg_file"' EXIT; dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' > "$pkg_file" || exit 1; awk -F '\t' '$1 ~ /^ii / {print "PKG\t" $2 "\t" $3}' "$pkg_file" || exit 1; elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf 'PKG\t%{NAME}\t%{VERSION}-%{RELEASE}\n' || exit 1; else echo 'No supported package manager' >&2; exit 1; fi; printf 'INVENTORY_COMPLETE\ttrue\n' '''
WINDOWS_COMMAND = r'''powershell -NoProfile -NonInteractive -Command "$o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_Processor | Select-Object -First 1; $d=Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\"; @{hostname=$env:COMPUTERNAME; os=$o.Caption; memory_bytes=$o.TotalVisibleMemorySize*1KB; cpu=$c.Name; disk_total_bytes=$d.Size; disk_free_bytes=$d.FreeSpace} | ConvertTo-Json -Compress"'''
WINDOWS_SSH_SCRIPT = r'''$ErrorActionPreference='Stop'; $o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_Processor | Select-Object -First 1; $d=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,Size,FreeSpace); $p=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | ForEach-Object { @{name=$_.DisplayName;version=$_.DisplayVersion;vendor=$_.Publisher} }); @{system=@{hostname=$env:COMPUTERNAME;os=$o.Caption;memory_bytes=[uint64]$o.TotalVisibleMemorySize*1024;cpu=$c.Name;disks=$d};packages=$p;note='Список ПО из реестра Windows'} | ConvertTo-Json -Depth 6 -Compress'''

WMI_SCRIPT = r'''
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new()
$inputData=[Console]::In.ReadToEnd() | ConvertFrom-Json
$option=New-CimSessionOption -Protocol Dcom
if ($inputData.username) {
 $secure=[System.Security.SecureString]::new()
 foreach($character in $inputData.password.ToCharArray()) { $secure.AppendChar($character) }
 $secure.MakeReadOnly()
 $credential=[pscredential]::new($inputData.username,$secure)
 $session=New-CimSession -ComputerName $inputData.host -SessionOption $option -Credential $credential -OperationTimeoutSec 15
} else { $session=New-CimSession -ComputerName $inputData.host -SessionOption $option -OperationTimeoutSec 15 }
try {
 $os=Get-CimInstance -CimSession $session -ClassName Win32_OperatingSystem
 $cpu=Get-CimInstance -CimSession $session -ClassName Win32_Processor | Select-Object -First 1
 $disks=@(Get-CimInstance -CimSession $session -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,Size,FreeSpace)

 $packages=@()
 foreach($root in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
  $keys=Invoke-CimMethod -CimSession $session -Namespace root/default -ClassName StdRegProv -MethodName EnumKey -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$root}
  if ($keys.ReturnValue -ne 0 -and $keys.ReturnValue -ne 2) { throw 'Не удалось прочитать реестр установленных программ' }
  foreach($key in $keys.sNames) {
   $path=$root+'\'+$key
   $listed=Invoke-CimMethod -CimSession $session -Namespace root/default -ClassName StdRegProv -MethodName EnumValues -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$path}
   if ($listed.ReturnValue -ne 0) { throw 'Не удалось перечислить значения реестра установленных программ' }
   $values=@{}
   foreach($field in @('DisplayName','DisplayVersion','Publisher')) {
    if ($field -notin $listed.sNames) { continue }
    $value=Invoke-CimMethod -CimSession $session -Namespace root/default -ClassName StdRegProv -MethodName GetStringValue -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$path;sValueName=$field}
    if ($value.ReturnValue -ne 0) { throw 'Не удалось прочитать запись реестра установленных программ' }
    $values[$field]=$value.sValue
   }
   $name=$values['DisplayName']; $version=$values['DisplayVersion']; $publisher=$values['Publisher']
   if (-not $name) { continue }
   $packages+=@{name=$name;version=$version;vendor=$publisher}
  }
 }
 @{system=@{hostname=$os.CSName;os=$os.Caption;memory_bytes=[uint64]$os.TotalVisibleMemorySize*1024;cpu=$cpu.Name;disks=$disks};packages=$packages;inventory_complete=$true;note='Список ПО получен из реестра компьютера; программы без регистрации могут отсутствовать'} | ConvertTo-Json -Depth 6 -Compress
} finally { Remove-CimSession $session }
'''


def collect_wmi(host, username, password):
    encoded = base64.b64encode(WMI_SCRIPT.encode('utf-16le')).decode('ascii')
    payload = json.dumps(
        {'host': host, 'username': username or '', 'password': password or ''},
        ensure_ascii=True,
    )
    try:
        completed = subprocess.run(
            [
                'powershell.exe',
                '-NoProfile',
                '-NonInteractive',
                '-EncodedCommand',
                encoded,
            ],
            input=payload,
            text=True,
            encoding='utf-8',
            errors='replace',
            capture_output=True,
            timeout=120,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(
            'Не удалось выполнить WMI-аудит: соединение недоступно или истекло время ожидания'
        ) from exc
    if completed.returncode:
        raise ValueError(
            'WMI-аудит не выполнен: проверьте доступ DCOM, права учётной записи и доступ к реестру'
        )
    if len(completed.stdout) > 4_000_000:
        raise ValueError('Результат WMI-аудита превышает 4 МБ')
    try:
        return json.loads(completed.stdout)
    except ValueError as exc:
        raise ValueError('Некорректный результат WMI-аудита') from exc


def ssh_host_fingerprint(key):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode(
        'ascii'
    ).rstrip('=')


class PinnedHostKeyPolicy:
    def __init__(self, fingerprint):
        self.fingerprint = fingerprint

    def missing_host_key(self, client, hostname, key):
        actual = ssh_host_fingerprint(key)
        if actual != self.fingerprint:
            raise ValueError(
                f'Ключ SSH-сервера не совпадает с закреплённым отпечатком: получен {actual}'
            )


def collect_ssh(host, username, password, os_type, host_fingerprint=None):
    import paramiko

    if not username:
        raise ValueError('Укажите имя пользователя SSH')
    client = paramiko.SSHClient()
    if not host_fingerprint:
        client.load_system_host_keys()
    client.set_missing_host_key_policy(
        PinnedHostKeyPolicy(host_fingerprint)
        if host_fingerprint
        else paramiko.AutoAddPolicy()
    )
    try:
        client.connect(
            hostname=host,
            username=username,
            password=password or None,
            timeout=8,
            banner_timeout=8,
            auth_timeout=8,
            look_for_keys=not bool(password),
            allow_agent=not bool(password),
        )
        command = (
            'powershell -NoProfile -NonInteractive -EncodedCommand '
            + base64.b64encode(WINDOWS_SSH_SCRIPT.encode('utf-16le')).decode('ascii')
            if os_type == 'windows'
            else LINUX_COMMAND
        )
        started = time.monotonic()
        _, out, err = client.exec_command(command, timeout=30)
        out.channel.settimeout(0.2)
        deadline = started + 30
        chunks = []
        while True:
            if time.monotonic() >= deadline:
                out.channel.close()
                raise ValueError('Превышено время ожидания команды аудита')
            try:
                chunk = out.channel.recv(65536)
            except socket.timeout:
                if out.channel.exit_status_ready():
                    break
                continue
            if not chunk:
                if out.channel.exit_status_ready():
                    break
                continue
            chunks.append(chunk)
            if sum(map(len, chunks)) > 1024 * 1024:
                raise ValueError('Результат аудита превышает 1 МБ')
        output = b''.join(chunks)
        if out.channel.recv_exit_status() != 0:
            raise ValueError('Команда аудита завершилась с ошибкой')
        text = output.decode('utf-8', 'replace')
        if os_type == 'windows':
            result = json.loads(text)
            result['ssh_host_fingerprint'] = ssh_host_fingerprint(
                client.get_transport().get_remote_server_key()
            )
            return result
        fields = {}
        packages = []
        for line in text.splitlines():
            parts = line.split('\t', 2)
            if parts[0] == 'PKG' and len(parts) == 3:
                packages.append({'name': parts[1], 'version': parts[2]})
            elif len(parts) >= 2:
                fields[parts[0]] = parts[1]
        if fields.pop('INVENTORY_COMPLETE', None) != 'true':
            raise ValueError('Инвентаризация ПО не завершена')
        return {
            'system': fields,
            'packages': packages,
            'inventory_complete': True,
            'ssh_host_fingerprint': ssh_host_fingerprint(
                client.get_transport().get_remote_server_key()
            ),
            'note': 'Пакетные имена и версии требуют подтверждённого сопоставления с производителем/CPE',
        }
    finally:
        client.close()


def check_port(host, port):
    try:
        with socket.create_connection((host, port), timeout=4):
            return {'port': port, 'reachable': True}
    except OSError:
        return {
            'port': port,
            'reachable': False,
            'note': 'Закрыт, фильтруется или узел недоступен',
        }
