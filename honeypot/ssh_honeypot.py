"""
SSH honeypot: a fake SSH server that records everything attackers try.

It speaks real SSH (via paramiko), so bots and humans connect with normal
tools. Every connection, login attempt, command and tunnelling request is
written to the JSON Lines event log for the SIEM. Logins with common weak
passwords "succeed" and drop the attacker into FakeShell, which only returns
canned text: nothing the attacker types is ever executed.

Run from the repo root:
    python -m honeypot.ssh_honeypot

Settings come from environment variables (see Config.from_env). The defaults
are safe for local testing: listen on 127.0.0.1:2222 only.
"""

import logging
import os
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import paramiko

from honeypot.event_logger import (
    EVENT_CLIENT_VERSION,
    EVENT_COMMAND,
    EVENT_CONNECT,
    EVENT_DISCONNECT,
    EVENT_LOGIN_FAILED,
    EVENT_LOGIN_SUCCESS,
    EventLogger,
    new_session_id,
)
from honeypot.fake_shell import FakeShell

EVENT_TUNNEL = "tunnel.request"  # attacker tried to use us as a proxy (T1090)

# Same banner as the stock OpenSSH on Ubuntu 24.04, so scanners see nothing odd.
SSH_BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"

MAX_AUTH_TRIES = 6        # OpenSSH default: disconnect after this many failures
LOGIN_TIMEOUT = 60        # seconds to authenticate and open a session
IDLE_TIMEOUT = 180        # seconds of silence before we hang up
SESSION_LIMIT = 600       # hard cap on any session's length
MAX_LINE_BYTES = 4096     # longest command line we buffer

# Logins "succeed" with these, so we capture what attackers do next.
ACCEPTED_PASSWORDS = frozenset({
    "root", "admin", "password", "123456", "12345678", "1234", "12345",
    "123456789", "qwerty", "toor", "ubuntu", "test", "admin123", "pass",
    "1qaz2wsx", "P@ssw0rd", "changeme", "default", "raspberry", "111111",
})


def password_accepted(username: str, password: str) -> bool:
    """Accept weak passwords, or the username reused as the password."""
    return password in ACCEPTED_PASSWORDS or (bool(username) and password == username)


@dataclass(frozen=True)
class Config:
    bind: str = "127.0.0.1"
    port: int = 2222
    log_path: str = "logs/events.jsonl"
    host_key_path: str = "data/host_key"
    sensor: str = "maplepot-01"
    max_connections: int = 50
    echo: bool = False

    @classmethod
    def from_env(cls) -> "Config":
        env = os.environ.get
        return cls(
            bind=env("HONEYPOT_BIND", cls.bind),
            port=int(env("HONEYPOT_PORT", cls.port)),
            log_path=env("HONEYPOT_LOG", cls.log_path),
            host_key_path=env("HONEYPOT_HOST_KEY", cls.host_key_path),
            sensor=env("SENSOR_NAME", cls.sensor),
            max_connections=int(env("HONEYPOT_MAX_CONNECTIONS", cls.max_connections)),
            echo=env("HONEYPOT_ECHO", "0") == "1",
        )


def load_or_create_host_key(path: str) -> paramiko.PKey:
    """Load the server's host key, generating an RSA key on first run.

    For a closer match to real Ubuntu, create an Ed25519 key instead with:
        ssh-keygen -t ed25519 -f data/host_key -N ""
    """
    key_file = Path(path)
    if key_file.exists():
        return paramiko.PKey.from_path(key_file)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key = paramiko.RSAKey.generate(3072)
    key.write_private_key_file(str(key_file))
    os.chmod(key_file, 0o600)
    return key


def _motd(shell: FakeShell) -> str:
    last = datetime.now(timezone.utc) - timedelta(days=1, hours=3, minutes=17)
    stamp = f"{last:%a %b} {last.day:2d} {last:%H:%M:%S %Y}"
    return (
        f"Welcome to Ubuntu {shell.host.ubuntu_release} LTS "
        f"(GNU/Linux {shell.host.kernel} x86_64)\n\n"
        " * Documentation:  https://help.ubuntu.com\n"
        " * Management:     https://landscape.canonical.com\n"
        " * Support:        https://ubuntu.com/pro\n\n"
        f"Last login: {stamp} from 10.0.0.12\n"
    )


class HoneypotSession(paramiko.ServerInterface):
    """paramiko's callbacks for one connection: decides and logs every request."""

    def __init__(self, logger: EventLogger, src_ip: str, src_port: int, dst_port: int):
        self.logger = logger
        self.ids = {
            "protocol": "ssh", "session_id": new_session_id(),
            "src_ip": src_ip, "src_port": src_port, "dst_port": dst_port,
        }
        self.failed_attempts = 0
        self.locked_out = False
        self.username: str | None = None
        self.pty = False
        self.exec_command: str | None = None
        self.ready = threading.Event()  # set when a shell or exec is requested
        self.transport: paramiko.Transport | None = None

    def log(self, event_type: str, **fields) -> None:
        self.logger.log(event_type, **self.ids, **fields)

    # -------------------------------------------------------------- auth

    def get_allowed_auths(self, username):
        return "password,publickey"

    def _fail(self) -> int:
        self.failed_attempts += 1
        if self.failed_attempts >= MAX_AUTH_TRIES and not self.locked_out:
            # Hang up like OpenSSH does. Close from another thread, a moment
            # later, so the failure reply is sent first.
            self.locked_out = True
            if self.transport is not None:
                threading.Timer(0.2, self.transport.close).start()
        return paramiko.AUTH_FAILED

    def _hang_up(self) -> int:
        # Backstop for a client that is quicker than the timer: never answer
        # a login after the lockout. Closing from inside paramiko's own thread
        # is safe; paramiko does the same when it disconnects a client itself.
        if self.transport is not None:
            self.transport.close()
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        if self.locked_out:
            return self._hang_up()
        attempt = self.failed_attempts + 1
        if password_accepted(username, password):
            self.username = username
            self.log(EVENT_LOGIN_SUCCESS, method="password", username=username,
                     password=password, attempt=attempt)
            return paramiko.AUTH_SUCCESSFUL
        self.log(EVENT_LOGIN_FAILED, method="password", username=username,
                 password=password, attempt=attempt)
        return self._fail()

    def check_auth_publickey(self, username, key):
        if self.locked_out:
            return self._hang_up()
        # Never accept keys, but the fingerprint links one attacker across IPs.
        self.log(EVENT_LOGIN_FAILED, method="publickey", username=username,
                 key_type=key.get_name(), fingerprint=key.fingerprint,
                 attempt=self.failed_attempts + 1)
        return self._fail()

    # ---------------------------------------------------------- channels

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        host, port = destination
        self.log(EVENT_TUNNEL, destination=f"{host}:{port}")
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        self.pty = True
        return True

    def check_channel_window_change_request(self, channel, width, height,
                                            pixelwidth, pixelheight):
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.exec_command = command.decode("utf-8", errors="replace")
        self.ready.set()
        return True


class _Terminal:
    """Turns raw keystrokes into lines, echoing them like a real pty would."""

    def __init__(self, chan: paramiko.Channel, echo: bool):
        self.chan, self.echo = chan, echo
        self.buf = bytearray()
        self.in_escape = False
        self.last_cr = False

    def send(self, text: str) -> None:
        if self.echo:
            text = text.replace("\n", "\r\n")
        self.chan.sendall(text.encode("utf-8", errors="replace"))

    def _echo(self, data: bytes) -> None:
        if self.echo:
            self.chan.sendall(data)

    def feed(self, data: bytes):
        """Yield ("line", text), ("interrupt", "") or ("eof", "") events."""
        for byte in data:
            was_cr, self.last_cr = self.last_cr, byte == 13
            if self.in_escape:                     # skip arrow keys etc.
                self.in_escape = not (64 <= byte <= 126 and byte != 91)
            elif byte == 27:
                self.in_escape = True
            elif byte in (13, 10):
                if byte == 10 and was_cr:          # "\r\n" counts as one Enter
                    continue
                self._echo(b"\r\n")
                line = self.buf.decode("utf-8", errors="replace")
                self.buf.clear()
                yield "line", line
            elif byte in (8, 127):                 # backspace
                if self.buf:
                    self.buf.pop()
                    self._echo(b"\b \b")
            elif byte == 3:                        # Ctrl-C
                self.buf.clear()
                self._echo(b"^C\r\n")
                yield "interrupt", ""
            elif byte == 4:                        # Ctrl-D
                if not self.buf:
                    yield "eof", ""
            elif byte >= 32 and len(self.buf) < MAX_LINE_BYTES:
                self.buf.append(byte)
                self._echo(bytes([byte]))


def _run_command(session: HoneypotSession, shell: FakeShell, line: str, mode: str):
    result = shell.handle(line)
    if line.strip():
        fields = {"command": line, "mode": mode}
        if result.downloads:
            fields["downloads"] = result.downloads
        session.log(EVENT_COMMAND, **fields)
    return result


def _interactive(chan: paramiko.Channel, session: HoneypotSession,
                 shell: FakeShell, deadline: float) -> str:
    """Run the shell until it ends; return why it ended."""
    term = _Terminal(chan, echo=session.pty)
    term.send(_motd(shell))
    term.send(shell.prompt)
    chan.settimeout(IDLE_TIMEOUT)
    while time.monotonic() < deadline:
        try:
            data = chan.recv(1024)
        except socket.timeout:
            term.send("\ntimed out waiting for input: auto-logout\n")
            return "idle timeout"
        if not data:
            return "client closed"
        for kind, line in term.feed(data):
            if kind == "eof":
                term.send("logout\n")
                return "logout"
            if kind == "line":
                result = _run_command(session, shell, line, "shell")
                term.send(result.output)
                if result.exit:
                    term.send("logout\n")
                    return "logout"
            term.send(shell.prompt)
    return "session limit"


def _wait_for_channel(transport, session):
    start = time.monotonic()
    while time.monotonic() - start < LOGIN_TIMEOUT:
        if session.locked_out or not transport.is_active():
            return None
        chan = transport.accept(1)
        if chan is not None:
            return chan
    return None


def handle_connection(sock: socket.socket, addr, host_key: paramiko.PKey,
                      logger: EventLogger, dst_port: int) -> None:
    """Serve one attacker connection from start to finish."""
    session = HoneypotSession(logger, addr[0], addr[1], dst_port)
    session.log(EVENT_CONNECT)
    started = time.monotonic()
    reason = "client closed"
    transport = paramiko.Transport(sock)
    session.transport = transport
    transport.local_version = SSH_BANNER
    transport.add_server_key(host_key)
    transport.banner_timeout = transport.auth_timeout = transport.handshake_timeout = 30
    try:
        try:
            transport.start_server(server=session)
        except (paramiko.SSHException, EOFError, OSError):
            reason = "handshake failed"
            return
        finally:
            if transport.remote_version:
                session.log(EVENT_CLIENT_VERSION, client_version=transport.remote_version)

        chan = _wait_for_channel(transport, session)
        if chan is None:
            reason = "too many auth failures" if session.locked_out else "no session opened"
            return
        if not session.ready.wait(10):
            reason = "no shell requested"
            return

        shell = FakeShell(username=session.username or "root")
        if session.exec_command is not None:
            result = _run_command(session, shell, session.exec_command, "exec")
            chan.sendall(result.output.encode("utf-8", errors="replace"))
            chan.send_exit_status(0)
            reason = "exec complete"
        else:
            reason = _interactive(chan, session, shell, started + SESSION_LIMIT)
    except (paramiko.SSHException, EOFError, OSError):
        reason = "connection error"
    finally:
        transport.close()
        session.log(EVENT_DISCONNECT, reason=reason,
                    duration_s=round(time.monotonic() - started, 2))


class HoneypotServer:
    """Accepts TCP connections and hands each one to its own thread."""

    def __init__(self, config: Config, logger: EventLogger | None = None,
                 host_key: paramiko.PKey | None = None):
        self.config = config
        self.logger = logger or EventLogger(config.log_path, sensor=config.sensor,
                                            echo=config.echo)
        self.host_key = host_key or load_or_create_host_key(config.host_key_path)
        self._slots = threading.BoundedSemaphore(config.max_connections)
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((config.bind, config.port))
        self.sock.listen(100)
        self.sock.settimeout(1.0)  # lets Ctrl-C and stop() work on Windows too
        self.port = self.sock.getsockname()[1]

    def _worker(self, client, addr):
        try:
            handle_connection(client, addr, self.host_key, self.logger, self.port)
        finally:
            client.close()
            self._slots.release()

    def serve_forever(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                client.close()  # full: drop the connection rather than queue it
                continue
            threading.Thread(target=self._worker, args=(client, addr), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()


def main() -> None:
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # bots send junk constantly
    config = Config.from_env()
    server = HoneypotServer(config)
    print(f"SSH service listening on {config.bind}:{server.port}, "
          f"logging to {config.log_path}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()


if __name__ == "__main__":
    main()
