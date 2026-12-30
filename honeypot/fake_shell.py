"""Fake Linux shell for the SSH honeypot.

Takes whatever an attacker types and returns believable output, without ever
executing anything. There is deliberately no subprocess, os.system, eval or
network access in this module: every reply comes from the canned data below.

The shell keeps a little per-session state (current directory, history) so
that common recon sequences such as `cd /tmp; ls; pwd` stay consistent.
Download attempts (wget/curl) are not performed; their URLs are returned in
`ShellResult.downloads` so the SSH layer can log them for the SIEM.

Host identity (hostname, kernel, CPU, OS release) comes from SENSOR_* environment
variables set privately on the server, so the real values never appear in this
public repository. The defaults below are deliberately generic.
"""

from __future__ import annotations

import os
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone

ARCH = "x86_64"
MAX_PIPELINE_COMMANDS = 20  # stop pathological one-liners from looping forever


@dataclass(frozen=True)
class HostProfile:
    """What the fake machine claims to be. Should mirror the real host."""

    hostname: str = "ubuntu-server"
    kernel: str = "6.8.0-1021-oracle"
    kernel_version: str = "#21-Ubuntu SMP Fri Oct 10 14:02:11 UTC 2025"
    cpu_model: str = "AMD EPYC 7551 32-Core Processor"
    ubuntu_release: str = "24.04.3"

    @classmethod
    def from_env(cls) -> "HostProfile":
        """Build a profile from SENSOR_* environment variables, falling back to defaults."""
        defaults = cls()
        return cls(**{
            name: os.environ.get(f"SENSOR_{name.upper()}", getattr(defaults, name))
            for name in ("hostname", "kernel", "kernel_version", "cpu_model", "ubuntu_release")
        })


def _build_files(host: HostProfile) -> dict[str, str]:
    """Contents of the readable fake files for one host profile."""
    return {
    "/etc/hostname": f"{host.hostname}\n",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin\n"
        "sshd:x:107:65534::/run/sshd:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
    ),
    "/etc/os-release": (
        f'PRETTY_NAME="Ubuntu {host.ubuntu_release} LTS"\n'
        'NAME="Ubuntu"\n'
        'VERSION_ID="24.04"\n'
        f'VERSION="{host.ubuntu_release} LTS (Noble Numbat)"\n'
        "VERSION_CODENAME=noble\n"
        "ID=ubuntu\n"
        "ID_LIKE=debian\n"
        'HOME_URL="https://www.ubuntu.com/"\n'
    ),
    "/etc/issue": f"Ubuntu {host.ubuntu_release} LTS \\n \\l\n\n",
    "/proc/cpuinfo": "".join(
        f"processor\t: {n}\n"
        "vendor_id\t: AuthenticAMD\n"
        "cpu family\t: 23\n"
        "model\t\t: 1\n"
        f"model name\t: {host.cpu_model}\n"
        "cpu MHz\t\t: 1996.249\n"
        "cache size\t: 512 KB\n"
        f"core id\t\t: {n}\n"
        "cpu cores\t: 1\n"
        "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov sse sse2 ht syscall nx lm\n\n"
        for n in range(2)
    ),
    "/proc/meminfo": (
        "MemTotal:         974848 kB\n"
        "MemFree:          151236 kB\n"
        "MemAvailable:     742716 kB\n"
        "SwapTotal:       2097148 kB\n"
        "SwapFree:        2097148 kB\n"
    ),
    "/root/.bash_history": "",
    "/home/ubuntu/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n",
}

_DIRS: dict[str, list[str]] = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "media", "mnt", "opt",
          "proc", "root", "run", "sbin", "snap", "srv", "sys", "tmp", "usr", "var"],
    "/etc": ["hostname", "issue", "os-release", "passwd", "ssh"],
    "/etc/ssh": ["sshd_config"],
    "/home": ["ubuntu"],
    "/home/ubuntu": [".bashrc"],
    "/proc": ["cpuinfo", "meminfo"],
    "/root": [],
    "/tmp": [],
    "/var": ["log", "tmp", "www"],
    "/var/tmp": [],
    "/var/log": ["auth.log", "syslog"],
    "/dev/shm": [],
    "/usr": ["bin", "lib", "local", "sbin", "share"],
}
# Parent directories that must also be "cd-able" even if not listed above.
for _d in list(_DIRS):
    _p = posixpath.dirname(_d)
    while _p and _p not in _DIRS:
        _DIRS[_p] = []
        _p = posixpath.dirname(_p)

_PS = (
    "    PID TTY          TIME CMD\n"
    "   1874 pts/0    00:00:00 bash\n"
    "   1902 pts/0    00:00:00 ps\n"
)
_PS_AUX = (
    "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
    "root           1  0.0  1.3 167436 12988 ?        Ss   Nov18   0:41 /sbin/init\n"
    "root         412  0.0  0.6  17388  6532 ?        Ss   Nov18   0:00 /usr/lib/systemd/systemd-logind\n"
    "root         688  0.0  0.8  12020  8104 ?        Ss   Nov18   0:02 sshd: /usr/sbin/sshd -D\n"
    "root        1874  0.0  0.5   8648  5376 pts/0    Ss   10:02   0:00 -bash\n"
    "root        1903  0.0  0.4  10072  3840 pts/0    R+   10:03   0:00 ps aux\n"
)
_FREE = (
    "               total        used        free      shared  buff/cache   available\n"
    "Mem:          974848      231604      151236        5120      592008      742716\n"
    "Swap:        2097148           0     2097148\n"
)
_FREE_H = (
    "               total        used        free      shared  buff/cache   available\n"
    "Mem:           952Mi       226Mi       147Mi       5.0Mi       578Mi       725Mi\n"
    "Swap:          2.0Gi          0B       2.0Gi\n"
)
_IP_ADDR = (
    "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
    "    inet 127.0.0.1/8 scope host lo\n"
    "2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9000 qdisc fq_codel state UP group default qlen 1000\n"
    "    link/ether 02:00:17:0a:4c:91 brd ff:ff:ff:ff:ff:ff\n"
    "    inet 10.0.0.37/24 metric 100 brd 10.0.0.255 scope global dynamic ens3\n"
)

# Commands that "succeed" silently, as they would on a real box.
_SILENT = {
    "cd", "chmod", "chown", "export", "unset", "touch", "mkdir", "rm", "rmdir", "mv", "cp",
    "kill", "pkill", "killall", "sleep", "sync", "true", "ulimit", "umask", "alias", "set",
    "history -c", "clear", "crontab", "service", "systemctl", "nohup", "source", ".",
}

_URL_RE = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)
_SEPARATORS = {";", "&&", "||", "&"}


@dataclass
class ShellResult:
    """What one line of attacker input produced."""

    output: str = ""
    exit: bool = False                      # attacker typed exit/logout
    downloads: list[str] = field(default_factory=list)  # URLs from wget/curl/etc.


class FakeShell:
    """One fake shell per SSH session. Holds only harmless in-memory state."""

    def __init__(self, username: str = "root", host: HostProfile | None = None) -> None:
        self.host = host or HostProfile.from_env()
        self.files = _build_files(self.host)
        self.username = username
        self.home = "/root" if username == "root" else f"/home/{username}"
        # Per-session copy, so one attacker's state never leaks into another session.
        self.dirs: dict[str, list[str]] = {k: list(v) for k, v in _DIRS.items()}
        self.dirs.setdefault(self.home, [])
        self.cwd = self.home
        self.history: list[str] = []

    @property
    def prompt(self) -> str:
        where = "~" if self.cwd == self.home else self.cwd
        sigil = "#" if self.username == "root" else "$"
        return f"{self.username}@{self.host.hostname}:{where}{sigil} "

    # ------------------------------------------------------------------ public

    def handle(self, line: str) -> ShellResult:
        """Return the reply to one line of input. Never executes anything."""
        result = ShellResult()
        line = line.strip()
        if not line:
            return result
        self.history.append(line)

        try:
            lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|")
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            result.output = "-bash: syntax error: unexpected end of file\n"
            return result

        outputs: list[str] = []
        for count, pipeline in enumerate(self._split(tokens, _SEPARATORS)):
            if count >= MAX_PIPELINE_COMMANDS:
                break
            text = self._run_pipeline(pipeline, result)
            outputs.append(text)
            if result.exit:
                break
        result.output = "".join(outputs)
        return result

    # ----------------------------------------------------------------- helpers

    @staticmethod
    def _split(tokens: list[str], seps: set[str]) -> list[list[str]]:
        groups: list[list[str]] = [[]]
        for tok in tokens:
            if tok in seps:
                groups.append([])
            else:
                groups[-1].append(tok)
        return [g for g in groups if g]

    def _run_pipeline(self, tokens: list[str], result: ShellResult) -> str:
        stages = self._split(tokens, {"|"})
        if not stages:  # e.g. a bare "|", which bash rejects
            return "-bash: syntax error near unexpected token `|'\n"
        text = self._run(stages[0], result)
        for stage in stages[1:]:
            text = self._filter(stage, text)
        return text

    def _filter(self, argv: list[str], text: str) -> str:
        """Very small subset of grep/wc/head/tail so common pipes look right."""
        cmd, args = argv[0], argv[1:]
        lines = text.splitlines(keepends=True)
        if cmd == "grep":
            pattern = next((a for a in args if not a.startswith("-")), "")
            invert = "-v" in args
            return "".join(l for l in lines if (pattern in l) != invert)
        if cmd == "wc":
            return f"{len(lines)}\n" if "-l" in args else f"{len(lines)} {len(text.split())} {len(text)}\n"
        if cmd in ("head", "tail"):
            n = 10
            for i, a in enumerate(args):
                if a == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                    n = int(args[i + 1])
                elif a.startswith("-") and a[1:].isdigit():
                    n = int(a[1:])
            return "".join(lines[:n] if cmd == "head" else lines[-n:])
        if cmd in ("sort", "uniq", "cat", "less", "more"):
            return text
        return self._run(argv, ShellResult())  # anything else: ignore piped input

    def _path(self, arg: str) -> str:
        if arg == "~" or arg.startswith("~/"):
            arg = self.home + arg[1:]
        return posixpath.normpath(posixpath.join(self.cwd, arg))

    def _run(self, argv: list[str], result: ShellResult) -> str:
        # Strip leading VAR=value assignments and sudo, as bash would.
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            argv = argv[1:]
        if argv and argv[0] == "sudo":
            argv = argv[1:]
        if not argv:
            return ""

        cmd, args = argv[0], argv[1:]
        base = posixpath.basename(cmd)

        if base in ("exit", "logout"):
            result.exit = True
            return ""
        if base == "cd":
            return self._cd(args)
        if base in ("wget", "curl", "tftp", "ftpget"):
            return self._download(base, args, result)
        if base in _SILENT or " ".join(argv) in _SILENT:
            return ""

        handler = getattr(self, f"_cmd_{base.replace('-', '_')}", None)
        if handler is not None and base.isidentifier():
            return handler(args)

        if cmd.startswith(("./", "/")) or base.endswith(".sh"):
            return f"-bash: {cmd}: No such file or directory\n"
        if base in ("sh", "bash") and args:
            return f"{base}: {args[0]}: No such file or directory\n"
        return f"-bash: {cmd}: command not found\n"

    # ---------------------------------------------------------------- commands

    def _cd(self, args: list[str]) -> str:
        target = self._path(args[0]) if args else self.home
        if target in self.files:
            return f"-bash: cd: {args[0]}: Not a directory\n"
        if target not in self.dirs:
            return f"-bash: cd: {args[0]}: No such file or directory\n"
        self.cwd = target
        return ""

    def _download(self, tool: str, args: list[str], result: ShellResult) -> str:
        urls = [a for a in args if _URL_RE.match(a)]
        if not urls:
            urls = [a for a in args if not a.startswith("-") and ("." in a or "/" in a)][:1]
        result.downloads.extend(urls)
        if not urls:
            return f"{tool}: missing URL\n"
        host = re.sub(r"^[a-z]+://", "", urls[0], flags=re.IGNORECASE).split("/")[0]
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", host):
            # Raw IPs skip DNS, so the realistic failure is a connection timeout.
            ip, _, port = host.partition(":")
            port = port or ("443" if urls[0].lower().startswith("https") else "80")
            if tool == "curl":
                return f"curl: (28) Failed to connect to {ip} port {port} after 130981 ms: Connection timed out\n"
            return f"Connecting to {ip}:{port}... failed: Connection timed out.\nRetrying.\n"
        if tool == "curl":
            return f"curl: (6) Could not resolve host: {host}\n"
        return (
            f"Resolving {host} ({host})... failed: Temporary failure in name resolution.\n"
            f"wget: unable to resolve host address '{host}'\n"
        )

    def _cmd_pwd(self, args: list[str]) -> str:
        return self.cwd + "\n"

    def _cmd_whoami(self, args: list[str]) -> str:
        return self.username + "\n"

    def _cmd_id(self, args: list[str]) -> str:
        if self.username == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n"
        return f"uid=1000({self.username}) gid=1000({self.username}) groups=1000({self.username}),27(sudo)\n"

    def _cmd_hostname(self, args: list[str]) -> str:
        return self.host.hostname + "\n"

    def _cmd_uname(self, args: list[str]) -> str:
        flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
        if "a" in flags:
            return f"Linux {self.host.hostname} {self.host.kernel} {self.host.kernel_version} {ARCH} {ARCH} {ARCH} GNU/Linux\n"
        parts = {"s": "Linux", "n": self.host.hostname, "r": self.host.kernel, "v": self.host.kernel_version,
                 "m": ARCH, "p": ARCH, "i": ARCH, "o": "GNU/Linux"}
        out = [parts[f] for f in flags if f in parts] or ["Linux"]
        return " ".join(out) + "\n"

    def _cmd_nproc(self, args: list[str]) -> str:
        return "2\n"

    def _cmd_free(self, args: list[str]) -> str:
        return _FREE_H if "-h" in args else _FREE

    def _cmd_uptime(self, args: list[str]) -> str:
        now = datetime.now(timezone.utc).strftime("%H:%M:%S")
        return f" {now} up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n"

    def _cmd_w(self, args: list[str]) -> str:
        return (self._cmd_uptime(args)
                + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                + f"{self.username:<8} pts/0    -                10:02    0.00s  0.02s  0.00s w\n")

    def _cmd_ps(self, args: list[str]) -> str:
        return _PS_AUX if any("a" in a for a in args) else _PS

    def _cmd_ip(self, args: list[str]) -> str:
        return _IP_ADDR if args and args[0] in ("a", "addr", "address") else (
            "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n")

    def _cmd_ifconfig(self, args: list[str]) -> str:
        return "-bash: ifconfig: command not found\n"  # not installed on Ubuntu by default

    def _cmd_echo(self, args: list[str]) -> str:
        if args and args[0] in ("-n", "-e", "-ne", "-en"):
            newline = "n" not in args[0]
            return " ".join(args[1:]) + ("\n" if newline else "")
        return " ".join(args) + "\n"

    def _cmd_history(self, args: list[str]) -> str:
        return "".join(f"{i:>5}  {cmd}\n" for i, cmd in enumerate(self.history, 1))

    def _cmd_cat(self, args: list[str]) -> str:
        out = []
        for name in (a for a in args if not a.startswith("-")):
            path = self._path(name)
            if path in self.files:
                out.append(self.files[path])
            elif path in self.dirs:
                out.append(f"cat: {name}: Is a directory\n")
            else:
                out.append(f"cat: {name}: No such file or directory\n")
        return "".join(out)

    def _cmd_ls(self, args: list[str]) -> str:
        names = [a for a in args if not a.startswith("-")] or ["."]
        show_hidden = any("a" in a for a in args if a.startswith("-"))
        out = []
        for name in names:
            path = self._path(name)
            if path in self.files:
                out.append(name + "\n")
                continue
            if path not in self.dirs:
                out.append(f"ls: cannot access '{name}': No such file or directory\n")
                continue
            entries = sorted(self.dirs[path])
            if not show_hidden:
                entries = [e for e in entries if not e.startswith(".")]
            if entries:
                out.append("  ".join(entries) + "\n")
        return "".join(out)

    def _cmd_which(self, args: list[str]) -> str:
        known = {"ls", "cat", "uname", "wget", "curl", "bash", "sh", "python3", "perl"}
        return "".join(f"/usr/bin/{a}\n" for a in args if a in known)
