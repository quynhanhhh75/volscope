from __future__ import annotations
from dataclasses import dataclass
LINUX_BANNER_MAGIC = b'Linux version '

@dataclass
class LinuxProfile:
    kernel_version: str = ''
    arch: str = 'x86_64'
    banner_offset: int = 0
    task_pid_offset: int = 0
    task_tgid_offset: int = 0
    task_comm_offset: int = 0
    task_mm_offset: int = 0
    task_tasks_offset: int = 0
    task_parent_offset: int = 0
    task_cred_offset: int = 0
    task_real_parent_offset: int = 0
    task_start_time_offset: int = 0

    @classmethod
    def detect_from_banner(cls, banner: str) -> 'LinuxProfile | None':
        if not banner.startswith('Linux version '):
            return None
        import re
        m = re.search('Linux version (\\d+\\.\\d+\\.\\d+)', banner)
        if not m:
            return None
        ver = m.group(1)
        return cls(kernel_version=ver)

    def to_dict(self) -> dict:
        return {'kernel_version': self.kernel_version, 'arch': self.arch, 'banner_offset': hex(self.banner_offset)}
__all__ = ['LinuxProfile', 'LINUX_BANNER_MAGIC']
