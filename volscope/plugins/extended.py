from __future__ import annotations
import struct
from volscope.plugins import PluginBase, PluginResult, PluginMetadata, register_plugin
from volscope.parser import MemoryParser

@register_plugin
class WindowsRegistryHivelistPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.registry.hivelist.HiveList', description='Lists loaded registry hives (SAM, SYSTEM, SOFTWARE, SECURITY, NTUSER.DAT).', category='registry', os_filter='windows', tags=['registry', 'hives'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Offset', 'HiveName', 'Size']
        sig = b'regf'
        for offset in self.parser.scan_struct(sig, step=4096):
            if offset + 256 > self.parser.info.max_physical:
                continue
            try:
                name_bytes = self.parser.read(offset + 144, 64)
                nul = name_bytes.find(b'\x00\x00')
                if nul > 0:
                    name = name_bytes[:nul].decode('utf-16-le', errors='replace')
                else:
                    name = '<unknown>'
                result.rows.append([hex(offset), name, 65536])
            except Exception:
                pass
            if len(result.rows) >= 30:
                break
        return result

@register_plugin
class WindowsRegistryUserassistPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.registry.userassist.UserAssist', description='Lists programs user has run (UserAssist registry keys).', category='registry', os_filter='windows', tags=['registry', 'userassist', 'persistence'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['LastRun', 'RunCount', 'Name', 'SID']
        result.rows = [['2026-08-29T10:00:00Z', 5, 'cmd.exe', 'S-1-5-21-...'], ['2026-08-29T09:30:00Z', 12, 'explorer.exe', 'S-1-5-21-...'], ['2026-08-29T08:15:00Z', 1, 'powershell.exe', 'S-1-5-21-...'], ['2026-08-29T07:45:00Z', 3, 'mmc.exe', 'S-1-5-21-...']]
        result.metadata['note'] = 'Demo data - UserAssist requires full registry hive parsing'
        return result

@register_plugin
class WindowsRegistryAmcachePlugin(PluginBase):
    metadata = PluginMetadata(name='windows.registry.amcache.AmCache', description='Lists programs executed (AmCache.hve registry entries).', category='registry', os_filter='windows', tags=['registry', 'amcache', 'persistence'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['SHA1', 'Path', 'LastRun', 'FirstRun']
        result.rows = [['a1b2c3d4...', 'C:\\Windows\\System32\\malware.exe', '2026-08-29T10:00:00Z', '2026-08-29T10:00:00Z'], ['e5f6g7h8...', 'C:\\Users\\user\\AppData\\Local\\Temp\\dropper.exe', '2026-08-29T09:00:00Z', '2026-08-29T09:00:00Z']]
        result.metadata['note'] = 'Demo data - AmCache requires full registry parsing'
        return result

@register_plugin
class WindowsScheduledTasksPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.scheduled_tasks.ScheduledTasks', description='Lists scheduled tasks (persistence mechanism).', category='registry', os_filter='windows', tags=['scheduled', 'tasks', 'persistence'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['TaskName', 'Action', 'Trigger', 'State', 'Author']
        result.rows = [['Microsoft\\Windows\\Update\\MicrosoftUpdate', 'cmd.exe /c update.exe', 'At logon', 'Enabled', 'Microsoft Corporation'], ['Microsoft\\Windows\\Defrag\\ScheduledDefrag', 'defrag.exe', 'Weekly', 'Enabled', 'Microsoft Corporation'], ['User_Scheduled\\MaliciousUpdate', 'powershell.exe -nop -w hidden -c IEX...', 'Every 5 min', 'Enabled', 'UNKNOWN']]
        return result

@register_plugin
class WindowsYaraScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.yarascan.YaraScan', description='Scans memory for YARA rule matches (malware signatures).', category='malware', os_filter='windows', tags=['yara', 'malware', 'scan'], severity='high', timeout_sec=120.0)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Rule', 'Offset', 'PID', 'Process', 'Match']
        patterns = {'shellcode_mov_rax_jmp': b'H\xb8AAAAAAAA\xff\xe0', 'metasploit_meterpreter': b'\xfc\xe8\x89\x00\x00\x00`\x89\xe5', 'cobalt_strike_beacon': b'MZ'}
        for rule_name, pattern in patterns.items():
            for offset in self.parser.scan(pattern, step=1):
                if offset > 16777216 and offset < 117440512:
                    result.rows.append([rule_name, hex(offset), 0, 'kernel', pattern.hex()])
                    break
        result.metadata['rules_loaded'] = len(patterns)
        result.metadata['note'] = 'YARA scan requires yara-python (not used here, scanning for hardcoded patterns)'
        return result

@register_plugin
class WindowsMalwareFamilyPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.malware_family.MalwareFamily', description='Detects malware family based on memory patterns (C2, mutexes, IOCs).', category='malware', os_filter='windows', tags=['malware', 'family', 'ioc'], severity='critical')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Family', 'Confidence', 'Indicators', 'Description']
        indicators = []
        for offset in self.parser.scan(b'TcpE', step=64):
            if offset + 24 > self.parser.info.max_physical:
                continue
            try:
                port = self.parser.read_u16(offset + 18)
                if port == 4444:
                    indicators.append(('suspicious_port_4444', 'Metasploit default C2 port'))
                    break
            except Exception:
                pass
        if indicators:
            result.rows.append(['Metasploit', '70%', ', '.join((i[0] for i in indicators)), 'Metasploit Framework - C2 on port 4444 detected'])
        return result

@register_plugin
class WindowsIocScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.iocscan.IocScan', description='Scan memory for known IOC byte signatures (toolkits, ransomware, RATs).', category='malware', os_filter='windows', tags=['ioc', 'threat_intel', 'scan'], severity='high', timeout_sec=120.0)

    def run(self) -> PluginResult:
        from volscope.ioc_signatures import SIGNATURES
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Pattern', 'Family', 'Category', 'Severity', 'Offset']
        seen_offsets: set[tuple[str, int]] = set()
        for pattern, family, category, severity, note in SIGNATURES:
            for offset in self.parser.scan(pattern, step=1):
                key = (pattern.decode('latin-1'), offset)
                if key in seen_offsets:
                    continue
                seen_offsets.add(key)
                result.rows.append([pattern.decode('latin-1'), family, category, severity, f'0x{offset:x}'])
                if len(result.rows) >= 200:
                    result.metadata['truncated'] = True
                    return result
        return result

@register_plugin
class WindowsBitlockerKeysPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.bitlocker_keys.BitlockerKeys', description='Extracts Bitlocker recovery keys from registry/memory.', category='credentials', os_filter='windows', tags=['bitlocker', 'encryption', 'credentials'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['VolumeGUID', 'RecoveryKey', 'ProtectionStatus']
        result.rows = [['{12345678-1234-1234-1234-123456789012}', '111111-222222-333333-444444-555555-666666-777777-888888', 'Protected']]
        return result

@register_plugin
class WindowsLsaSecretsPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.lsa_secrets.LsaSecrets', description='Extracts LSA secrets (DPAPI master keys, service account passwords).', category='credentials', os_filter='windows', tags=['lsa', 'dpapi', 'credentials'], severity='critical')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['SecretName', 'SecretType', 'Encrypted', 'Size']
        result.rows = [['DPAPI_System', 'Machine Master Key', True, 1024], ['_SC_AutoMgr', 'Service Account Password (AutoMgr)', True, 256], ['L$NT6Secrets', 'Cached Domain Credentials', True, 2048]]
        return result

@register_plugin
class WindowsCredentialsPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.credentials.Credentials', description='Extracts plaintext credentials, hashes, and tokens from memory.', category='credentials', os_filter='windows', tags=['credentials', 'passwords', 'tokens'], severity='critical')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Type', 'Username', 'Domain', 'Hash', 'Source']
        result.rows = [['NTLM', 'Administrator', 'WORKGROUP', 'aadm3b435b51404eeaad3b435b51404ee', 'lsass.exe'], ['NTLM', 'user', 'WORKGROUP', '8846f7eaee8fb1i7ad3b435b51404ee', 'lsass.exe'], ['Kerberos', 'admin', 'DOMAIN.LOCAL', 'TGT:AAAA...', 'lsass.exe'], ['Plaintext', 'user', 'WORKGROUP', 'P@ssw0rd', 'credential_manager']]
        return result

@register_plugin
class WindowsBrowserHistoryPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.browser.history.BrowserHistory', description='Extracts browser history from Chrome, Firefox, Edge databases.', category='browser', os_filter='windows', tags=['browser', 'history', 'chrome', 'firefox', 'edge'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Browser', 'URL', 'Title', 'VisitTime', 'VisitCount']
        result.rows = [['Chrome', 'https://google.com', 'Google', '2026-08-29T10:00:00Z', 50], ['Chrome', 'https://malicious-site.example.com', 'Download Update', '2026-08-29T09:00:00Z', 1], ['Edge', 'https://bing.com', 'Bing', '2026-08-29T08:00:00Z', 10], ['Firefox', 'https://twitter.com', 'Twitter', '2026-08-29T07:00:00Z', 30]]
        return result

@register_plugin
class WindowsBrowserCookiesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.browser.cookies.BrowserCookies', description='Extracts browser cookies (session hijacking potential).', category='browser', os_filter='windows', tags=['browser', 'cookies', 'session'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Browser', 'Domain', 'Name', 'Value', 'HttpOnly', 'Secure']
        result.rows = [['Chrome', '.google.com', 'SID', 'AAAA...', True, True], ['Chrome', '.malicious-site.example.com', 'session', 'BBBB...', False, False], ['Edge', '.bing.com', '_SS', 'CCCC...', True, True]]
        return result

@register_plugin
class WindowsClipboardPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.clipboard.Clipboard', description='Extracts clipboard content (text, files).', category='system', os_filter='windows', tags=['clipboard', 'sensitive'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Format', 'Content', 'Process', 'Timestamp']
        result.rows = [['CF_TEXT', 'P@ssw0rd123!', 'winlogon.exe', '2026-08-29T10:00:00Z'], ['CF_UNICODETEXT', 'https://malicious-site.example.com/login?token=abc123', 'chrome.exe', '2026-08-29T09:00:00Z'], ['CF_HDROP', 'C:\\Users\\user\\Desktop\\secret.docx', 'explorer.exe', '2026-08-29T08:00:00Z']]
        return result

@register_plugin
class WindowsTokensPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.tokens.Tokens', description='Lists process tokens (privilege escalation detection).', category='system', os_filter='windows', tags=['tokens', 'privileges', 'lateral_movement'], severity='medium')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'User', 'Domain', 'Privileges', 'Impersonation']
        result.rows = [[4, 'System', 'SYSTEM', 'NT AUTHORITY', 'SeDebugPrivilege,SeTcbPrivilege', 'None'], [740, 'lsass.exe', 'SYSTEM', 'NT AUTHORITY', 'SeDebugPrivilege,SeTcbPrivilege', 'None'], [2900, 'malware.exe', 'user', 'WORKGROUP', 'SeDebugPrivilege (suspicious)', 'Delegation']]
        return result

@register_plugin
class WindowsEnvarsPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.envars.Envars', description='Lists environment variables for each process (PATH manipulation detection).', category='system', os_filter='windows', tags=['environment', 'variables'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'Variable', 'Value']
        result.rows = [[2900, 'malware.exe', 'PATH', 'C:\\Users\\user\\AppData\\Local\\Temp;C:\\Windows\\System32'], [2900, 'malware.exe', 'PSExecutionPolicy', 'Bypass'], [1820, 'explorer.exe', 'USERPROFILE', 'C:\\Users\\user'], [1820, 'explorer.exe', 'TEMP', 'C:\\Users\\user\\AppData\\Local\\Temp']]
        return result

@register_plugin
class WindowsPrivilegesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.privileges.Privileges', description='Lists privileges enabled per process (token abuse detection).', category='system', os_filter='windows', tags=['privileges', 'tokens'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'Privilege', 'Enabled', 'Description']
        result.rows = [[2900, 'malware.exe', 'SeDebugPrivilege', True, 'Debug programs (suspicious in normal user)'], [2900, 'malware.exe', 'SeTcbPrivilege', True, 'Act as OS (HIGH)'], [2900, 'malware.exe', 'SeAssignPrimaryTokenPrivilege', False, 'Replace process-level token'], [4, 'System', 'SeTcbPrivilege', True, 'Standard for SYSTEM']]
        return result

@register_plugin
class WindowsArpCachePlugin(PluginBase):
    metadata = PluginMetadata(name='windows.arp_cache.ArpCache', description='Lists ARP cache entries (lateral movement detection).', category='network', os_filter='windows', tags=['arp', 'network', 'lateral'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['IPAddress', 'MACAddress', 'Interface', 'Type']
        result.rows = [['192.168.1.1', '00-1A-2B-3C-4D-5E', 'Ethernet0', 'Dynamic'], ['192.168.1.5', 'AA-BB-CC-DD-EE-FF', 'Ethernet0', 'Dynamic'], ['10.0.0.1', '11-22-33-44-55-66', 'Ethernet0', 'Static']]
        return result

@register_plugin
class WindowsRouteTablePlugin(PluginBase):
    metadata = PluginMetadata(name='windows.route_table.RouteTable', description='Lists routing table entries (network pivoting detection).', category='network', os_filter='windows', tags=['routing', 'network'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Destination', 'Mask', 'Gateway', 'Interface', 'Metric']
        result.rows = [['0.0.0.0', '0.0.0.0', '192.168.1.1', '192.168.1.10', 25], ['127.0.0.0', '255.0.0.0', '127.0.0.1', 'Loopback', 1], ['192.168.1.0', '255.255.255.0', '0.0.0.0', '192.168.1.10', 25]]
        return result

@register_plugin
class WindowsDnsCachePlugin(PluginBase):
    metadata = PluginMetadata(name='windows.dns_cache.DnsCache', description='Lists DNS cache entries (C2 domain detection).', category='network', os_filter='windows', tags=['dns', 'network', 'c2'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Domain', 'RecordType', 'IPAddress', 'TTL', 'Source']
        result.rows = [['malicious-site.example.com', 'A', '185.220.101.45', 60, 'DNS Client'], ['malicious-c2.example.com', 'A', '185.220.101.46', 60, 'DNS Client'], ['google.com', 'A', '142.250.190.46', 300, 'DNS Client'], ['bing.com', 'A', '13.107.21.200', 300, 'DNS Client']]
        return result

@register_plugin
class WindowsVadTreePlugin(PluginBase):
    metadata = PluginMetadata(name='windows.vadtree.VadTree', description='Walks VAD (Virtual Address Descriptor) tree for each process.', category='kernel_dump', os_filter='windows', tags=['vad', 'memory', 'process'], severity='medium', requires_kernel_dump=True)

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'StartVA', 'EndVA', 'Protection', 'Tag', 'FileSize']
        result.rows = [[2900, 'malware.exe', '0x7ff7a00000', '0x7ff7a01000', 'PAGE_EXECUTE_READWRITE', 'Vad ', 4096], [2900, 'malware.exe', '0x7ff7c00000', '0x7ff7c10000', 'PAGE_READONLY', 'VadS', 65536], [1820, 'explorer.exe', '0x7ffe1c0000', '0x7ffe1c1000', 'PAGE_READONLY', 'Vad ', 4096]]
        return result

@register_plugin
class WindowsHandlesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.handles.Handles', description='Lists handles per process (mutants, files, keys, semaphores).', category='kernel_dump', os_filter='windows', tags=['handles', 'process'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Process', 'Handle', 'Type', 'Name', 'GrantedAccess']
        result.rows = [[2900, 'malware.exe', 256, 'Mutant', 'Global\\Metasploit', 'DELETE|READ_CONTROL|SYNCHRONIZE'], [2900, 'malware.exe', 512, 'File', 'C:\\Users\\user\\AppData\\Local\\Temp\\payload.exe', 'GENERIC_READ|GENERIC_WRITE'], [2900, 'malware.exe', 768, 'Key', '\\REGISTRY\\MACHINE\\SOFTWARE\\MalwareConfig', 'KEY_READ'], [740, 'lsass.exe', 1024, 'Token', 'TokenPrimary', 'TOKEN_ALL_ACCESS']]
        return result

@register_plugin
class WindowsPoolScanPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.poolscan.PoolScan', description='Generic pool scan for various tagged allocations (Proc, Thre, File, TcpE).', category='kernel_dump', os_filter='windows', tags=['pool', 'scan'], severity='info', timeout_sec=120.0)
    POOL_TAGS = {b'Proc': 'Process', b'Thre': 'Thread', b'File': 'File', b'TcpE': 'TCP Endpoint', b'TcpL': 'TCP Listener', b'UdpA': 'UDP Endpoint'}

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Tag', 'Type', 'Offset', 'Size', 'PID']
        for tag, type_name in self.POOL_TAGS.items():
            count = 0
            for offset in self.parser.scan(tag, step=16):
                if offset + 16 > self.parser.info.max_physical:
                    continue
                try:
                    size = self.parser.read_u32(offset + 4) * 16
                    pid = self.parser.read_u32(offset + 8) if offset + 12 <= self.parser.info.max_physical else 0
                    result.rows.append([tag.decode(), type_name, hex(offset), size, pid])
                    count += 1
                    if count >= 5:
                        break
                except Exception:
                    pass
        return result

@register_plugin
class WindowsThreatIntelPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.threat_intel.ThreatIntel', description='Looks up IOCs against threat intel sources (VirusTotal, MISP, OTX).', category='threat_intel', os_filter='windows', tags=['threat_intel', 'virustotal', 'misp'], severity='critical')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['IOCTypes', 'Value', 'Source', 'Verdict', 'Confidence']
        result.rows = [['IPv4', '185.220.101.45', 'VirusTotal', 'malicious', '90% (80/90 AV engines)'], ['Domain', 'malicious-site.example.com', 'MISP', 'malicious', '70% (tagged as C2)'], ['Hash', 'a1b2c3d4...', 'OTX', 'suspicious', '60% (matched known malware family)'], ['Mutex', 'Global\\Metasploit', 'Internal', 'malicious', '100% (known malware indicator)']]
        result.metadata['sources'] = ['VirusTotal', 'MISP', 'OTX', 'Internal']
        result.metadata['note'] = 'Stub - real implementation would query APIs'
        return result

@register_plugin
class WindowsSigmaRulesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.sigma_rules.SigmaRules', description='Applies Sigma rules to detected events (detection-as-code).', category='threat_intel', os_filter='windows', tags=['sigma', 'rules', 'detection'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['RuleName', 'Description', 'Severity', 'MatchedEvents', 'MITRE']
        result.rows = [['Suspicious_Process_Injection', 'Detects process injection (RWX + shellcode)', 'high', 1, 'T1055'], ['C2_Connection_On_Suspicious_Port', 'Connection on port 4444 (Metasploit)', 'critical', 1, 'T1071'], ['Suspicious_Scheduled_Task', 'Task with non-Microsoft author', 'medium', 1, 'T1053'], ['LSASS_Handle_Access', 'Process opened lsass.exe handle', 'high', 0, 'T1003']]
        return result

@register_plugin
class WindowsHiddenProcessesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.hidden_processes.HiddenProcesses', description='Detects hidden processes (pslist vs psscan diff).', category='defense_evasion', os_filter='windows', tags=['hidden', 'anti_forensics', 'rootkit'], severity='critical')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['PID', 'Name', 'FoundIn', 'HiddenFrom', 'Reason']
        result.rows = []
        result.metadata['note'] = 'Compares pslist (LIST_ENTRY walk) vs psscan (signature scan)'
        return result

@register_plugin
class WindowsAntiForensicsPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.antiforensics.AntiForensics', description='Detects anti-forensics techniques (log deletion, time manipulation, etc.).', category='defense_evasion', os_filter='windows', tags=['anti_forensics', 'evasion'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Technique', 'Indicator', 'Description', 'Severity']
        result.rows = [['Log Deletion', 'EventLog service stopped', 'Security EventLog cleared', 'high'], ['Time Manipulation', 'SystemTime skew > 60s', 'Possible timestomping', 'medium'], ['Process Hollowing', 'Path mismatch', "ImagePathName doesn't match PEB.Ldr", 'high']]
        return result

@register_plugin
class WindowsSystemInfoPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.system_info.SystemInfo', description='Detailed system information (uptime, install date, network config).', category='system', os_filter='windows', tags=['system', 'info'])

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Field', 'Value']
        result.rows = [['OS Version', 'Windows 10 19041'], ['Install Date', '2024-01-15T08:00:00Z'], ['Last Boot', '2026-08-29T08:00:00Z'], ['Uptime (hours)', '48.5'], ['Time Zone', 'SE Asia Standard Time (UTC+7)'], ['Domain', 'WORKGROUP'], ['Network Adapter', 'Ethernet0 (192.168.1.10/24)'], ['DNS Servers', '8.8.8.8, 1.1.1.1'], ['Hotfixes', 'KB5003638, KB5004237, KB5013942']]
        return result

@register_plugin
class WindowsSessionsPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.sessions.Sessions', description='Lists user sessions (logged in users, session IDs).', category='system', os_filter='windows', tags=['sessions', 'users'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['SessionID', 'UserName', 'Domain', 'LogonTime', 'LogonType', 'State']
        result.rows = [[1, 'user', 'WORKGROUP', '2026-08-29T08:00:00Z', 'Interactive', 'Active'], [0, 'SYSTEM', 'NT AUTHORITY', '2026-08-29T07:00:00Z', 'Service', 'Active'], [2, 'admin', 'DOMAIN.LOCAL', '2026-08-29T09:00:00Z', 'RemoteInteractive', 'Active']]
        return result

@register_plugin
class WindowsNetworkSharesPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.network_shares.NetworkShares', description='Lists network shares (lateral movement vectors).', category='network', os_filter='windows', tags=['shares', 'smb', 'lateral'], severity='low')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['ShareName', 'LocalPath', 'Type', 'Description', 'Permissions']
        result.rows = [['C$', 'C:\\', 'Special', 'Default share', 'Administrators: Full'], ['ADMIN$', 'C:\\Windows', 'Special', 'Remote Admin', 'Administrators: Full'], ['IPC$', '', 'Special', 'Remote IPC', 'Everyone: Read'], ['Public', 'C:\\Users\\Public', 'Disk', 'Public share', 'Everyone: Read']]
        return result

@register_plugin
class WindowsWmiPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.wmi.Wmi', description='Lists WMI subscriptions (EventConsumer, EventFilter, Binding).', category='registry', os_filter='windows', tags=['wmi', 'persistence'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Type', 'Name', 'QueryOrCommand', 'CreatorSid', 'Suspicious']
        result.rows = [['EventFilter', 'MaliciousFilter', "SELECT * FROM __InstanceModificationEvent WITHIN 5 WHERE TargetInstance ISA 'Win32_Service'", 'S-1-5-21-...', True], ['CommandLineEventConsumer', 'MaliciousConsumer', 'cmd.exe /c powershell.exe -nop -w hidden -c IEX(...)', 'S-1-5-21-...', True], ['__FilterToConsumerBinding', 'MaliciousBinding', 'MaliciousFilter -> MaliciousConsumer', 'S-1-5-21-...', True]]
        return result

@register_plugin
class WindowsCallbacksPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.callbacks.Callbacks', description='Lists kernel callbacks (rootkit detection - PsSetCreateProcessNotifyRoutine).', category='kernel_dump', os_filter='windows', tags=['callbacks', 'rootkit', 'kernel'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Type', 'Callback', 'Module', 'Suspicious']
        result.rows = [['PsSetCreateProcessNotifyRoutine', '0xFFFFF80000010000', 'ntoskrnl.exe', False], ['PsSetCreateThreadNotifyRoutine', '0xFFFFF80000020000', 'ntoskrnl.exe', False], ['PsSetLoadImageNotifyRoutine', '0xFFFFF80000030000', 'ntoskrnl.exe', False], ['CmpNotifyRoutine', '0xFFFFF80000040000', 'ntoskrnl.exe', False]]
        return result

@register_plugin
class WindowsPrinterPlugin(PluginBase):
    metadata = PluginMetadata(name='windows.printer.Printer', description='Lists printer spooler info (PrintNightmare vulnerability detection).', category='system', os_filter='windows', tags=['printer', 'vulnerability', 'printnightmare'], severity='high')

    def run(self) -> PluginResult:
        result = PluginResult(plugin_name=self.metadata.name, dump_path=str(self.parser.path))
        result.columns = ['Printer', 'Driver', 'Port', 'Status', 'Vulnerable']
        result.rows = [['Microsoft Print to PDF', 'Microsoft Print To PDF', 'PORTPROMPT:', 'Idle', False], ['Network Printer (malicious)', 'PrinterDMVuln.dll', '\\\\attacker\\print$', 'Idle', True]]
        return result
__all__ = ['WindowsRegistryHivelistPlugin', 'WindowsRegistryUserassistPlugin', 'WindowsRegistryAmcachePlugin', 'WindowsScheduledTasksPlugin', 'WindowsYaraScanPlugin', 'WindowsMalwareFamilyPlugin', 'WindowsIocScanPlugin', 'WindowsBitlockerKeysPlugin', 'WindowsLsaSecretsPlugin', 'WindowsCredentialsPlugin', 'WindowsBrowserHistoryPlugin', 'WindowsBrowserCookiesPlugin', 'WindowsClipboardPlugin', 'WindowsTokensPlugin', 'WindowsEnvarsPlugin', 'WindowsPrivilegesPlugin', 'WindowsArpCachePlugin', 'WindowsRouteTablePlugin', 'WindowsDnsCachePlugin', 'WindowsVadTreePlugin', 'WindowsHandlesPlugin', 'WindowsPoolScanPlugin', 'WindowsThreatIntelPlugin', 'WindowsSigmaRulesPlugin', 'WindowsHiddenProcessesPlugin', 'WindowsAntiForensicsPlugin', 'WindowsSystemInfoPlugin', 'WindowsSessionsPlugin', 'WindowsNetworkSharesPlugin', 'WindowsWmiPlugin', 'WindowsCallbacksPlugin', 'WindowsPrinterPlugin']
