# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""What is wrong with THIS machine, its network or its setup, in plain words.

The rest of the agent reports what failed. This module says why it usually
fails and what to do about it, so that a scan on a weak host or behind a
company proxy explains itself.
"""

from __future__ import annotations

import datetime
import math
import os
import re
import socket
import ssl
import time
import urllib.request
from typing import Any, Optional
from urllib.parse import urlparse

#: Documented in the README ("Resources").
MIN_MEMORY_MB = 2048
GOOD_CPUS = 2

_NO_NAME = re.compile(r"name or service not known|nodename nor servname|name resolution|"
                      r"getaddrinfo|no address associated", re.I)


def in_container() -> bool:
    return any(os.path.exists(path) for path in ("/.dockerenv", "/run/.containerenv"))


def _is_loopback(host: str) -> bool:
    return host == "localhost" or host.startswith("127.") or host == "::1"


def _env_proxy(url: str) -> Optional[str]:
    """The proxy the environment (HTTPS_PROXY and friends) names for `url`."""
    parts = urlparse(url)
    try:
        if parts.hostname and urllib.request.proxy_bypass(parts.hostname):
            return None
        proxies = urllib.request.getproxies()
    except Exception:
        return None
    return proxies.get(parts.scheme) or proxies.get("all")


# --------------------------------------------------------------------------
# the way to the engine
# --------------------------------------------------------------------------
def explain_engine(exc: BaseException, engine: str, proxy: Optional[str] = None) -> str:
    """The usual cause of `exc` and what to do, or "" when it speaks for itself."""
    text = str(exc)
    host = urlparse(engine).hostname or engine
    proxy = proxy or _env_proxy(engine)
    shown = re.sub(r"//[^/@]*@", "//", proxy or "")
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text:
        if "not yet valid" in text or "expired" in text:
            return ("The certificate's dates do not fit this machine's clock, which says %s. "
                    "Correct the clock if that is wrong."
                    % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
        return ("Something between this machine and the engine replaces its certificate, usually a "
                "company proxy that inspects TLS. Save that proxy's CA certificate to a file and "
                "add --ca-cert FILE.")
    if "407" in text:
        return "The proxy wants a login: use --proxy-server with --proxy-username and --proxy-password."
    if proxy:
        return ("The connection goes through the proxy %s. Check that it is running and "
                "allows %s, or add %s to NO_PROXY." % (shown, host, host))
    if _NO_NAME.search(text):
        return "This machine cannot resolve the name %s. Check its DNS and the spelling." % host
    if "timed out" in text.lower() or "timeout" in type(exc).__name__.lower():
        return ("There was no answer. A firewall may be dropping the connection: the agent needs "
                "outbound HTTPS (port 443) to %s." % host)
    return ""


# --------------------------------------------------------------------------
# the way to the target
# --------------------------------------------------------------------------
def check_target(url: str, patience_s: float = 10.0) -> Optional[str]:
    """Why no scan of `url` can work from here, or None.

    Only for what is certain: the name does not resolve, nobody accepts the
    connection, or an https:// address does not speak TLS. A target that is
    just starting is given `patience_s`.
    """
    parts = urlparse(url)
    host = parts.hostname or ""
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "the target's port is not a number: %s" % url
    if not host or host.endswith(".localhost"):      # browsers resolve *.localhost themselves
        return None
    inside = ("\n       This agent runs in a container, where %s is the container itself. "
              "On Linux add\n       `--network host` to docker run. With Docker Desktop scan "
              "http://host.docker.internal:%d/ instead." % (host, port)
              if _is_loopback(host) and in_container() else "")
    until = time.monotonic() + patience_s
    while True:
        try:
            sock = socket.create_connection((host, port), timeout=max(3.0, patience_s))
            break
        except socket.gaierror as exc:
            if exc.errno != socket.EAI_AGAIN or time.monotonic() >= until:
                return ("the target's name %s does not resolve on this machine (%s). "
                        "Check the spelling and DNS." % (host, exc.strerror or exc))
        except OSError as exc:
            if time.monotonic() >= until:
                if isinstance(exc, TimeoutError):
                    return ("the target does not answer: no connection to %s port %d. "
                            "Is a firewall in between?%s" % (host, port, inside))
                return ("the target is not reachable: %s port %d: %s. Is the application running?%s"
                        % (host, port, exc.strerror or exc, inside))
        time.sleep(1.0)
    with sock:
        if parts.scheme != "https":
            return None
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.wrap_socket(sock, server_hostname=host).close()
        except ssl.SSLError as exc:
            if "WRONG_VERSION_NUMBER" in str(exc) or "RECORD_LAYER" in str(exc):
                return ("the target does not speak TLS on port %d. Use http:// instead of https://."
                        % port)
        except OSError:
            pass            # the browser may still manage; this check never guesses
    return None


# --------------------------------------------------------------------------
# the browser
# --------------------------------------------------------------------------
class BrowserFailure(RuntimeError):
    """The browser does not start, or keeps dying."""


_BROWSER_CAUSES = (
    (r"Executable doesn.t exist|playwright install\b",
     "The browser is not installed. Run `playwright install --with-deps chromium` in the same "
     "environment as the agent."),
    (r"missing dependencies|loading shared libraries",
     "The browser needs system libraries. Run `playwright install-deps chromium`."),
    (r"EROFS|read-only file system",
     "The browser needs a writable /tmp. With docker run --read-only add --tmpfs /tmp:mode=1777."),
    (r"ENOSPC|no space left", "The disk that holds /tmp is full (no space left)."),
    (r"EAGAIN|resource temporarily unavailable|pthread_create|cannot fork|unable to create.*thread",
     "This host allows too few processes or threads (docker --pids-limit, ulimit -u). "
     "The browser needs about 200."),
    (r"EMFILE|too many open files", "The open files limit is too low (ulimit -n)."),
)


def explain_browser(text: str) -> str:
    for pattern, cause in _BROWSER_CAUSES:
        if re.search(pattern, text, re.I):
            return cause
    return ("The usual reasons are too little memory (2 GB is the minimum) or a limit on processes "
            "(docker --pids-limit). `sekuscan-agent selftest` checks this without a scan.")


# --------------------------------------------------------------------------
# this machine
# --------------------------------------------------------------------------
def _read(path: str) -> str:
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _cgroup(name: str) -> str:
    """A cgroup v2 file of this process, "" where there is none."""
    own = next((line[3:].strip() for line in _read("/proc/self/cgroup").splitlines()
                if line.startswith("0::")), "/")
    return _read("/sys/fs/cgroup%s/%s" % (own.rstrip("/"), name))


def _field(text: str, name: str) -> int:
    found = re.search(r"^%s (\d+)$" % re.escape(name), text, re.M)
    return int(found.group(1)) if found else 0


def cpu_quota() -> Optional[float]:
    """CPUs this process may really use, None when unknown."""
    try:
        cpus: Optional[float] = float(len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        cpus = float(os.cpu_count() or 0) or None
    quota = _cgroup("cpu.max").split()
    if len(quota) == 2 and quota[0].isdigit() and int(quota[1]):
        limit = int(quota[0]) / int(quota[1])
        cpus = min(cpus, limit) if cpus else limit
    return cpus


def memory_mb() -> Optional[int]:
    """Memory this process may use. A container's own limit wins when lower."""
    found = re.search(r"^MemTotal:\s+(\d+)", _read("/proc/meminfo"), re.M)
    mem = int(found.group(1)) // 1024 if found else None
    limit = _cgroup("memory.max").strip()
    if limit.isdigit():
        mem = min(mem or 1 << 62, int(limit) // (1024 * 1024))
    return mem


def _cpus(value: float) -> str:
    return "%s CPU%s" % (("%.2f" % value).rstrip("0").rstrip("."), "" if value == 1 else "s")


class Host:
    """The machine during one scan: read once at the start, once at the end."""

    def __init__(self) -> None:
        self.cpus, self.memory = cpu_quota(), memory_mb()
        self.started = time.monotonic()
        self._oom = _field(_cgroup("memory.events"), "oom_kill")
        self._throttled = _field(_cgroup("cpu.stat"), "throttled_usec")

    @property
    def whole_cpus(self) -> Optional[int]:
        return max(1, math.ceil(self.cpus)) if self.cpus else None

    def notes(self, browser_restarts: int = 0) -> list[str]:
        out = []
        wall = max(1.0, time.monotonic() - self.started)
        if self.cpus and self.cpus < GOOD_CPUS:
            held = (_field(_cgroup("cpu.stat"), "throttled_usec") - self._throttled) / 1e6
            out.append("the agent had %s, %d are recommended%s" % (
                _cpus(self.cpus), GOOD_CPUS,
                "; its CPU limit was reached during much of the scan" if held > wall * 0.2 else ""))
        if self.memory and self.memory < MIN_MEMORY_MB * 0.9:      # a 2 GB machine shows less
            out.append("the agent had %d MB of memory, 2 GB is the minimum" % self.memory)
        killed = _field(_cgroup("memory.events"), "oom_kill") - self._oom
        if killed > 0:
            out.append("memory ran out: the system killed %d of the agent's processes" % killed)
        if browser_restarts:
            out.append("the browser was restarted %d time%s, usually because memory ran out"
                       % (browser_restarts, "" if browser_restarts == 1 else "s"))
        return out


def describe(out: str = ".") -> str:
    """One line about this machine, for `selftest`."""
    import platform
    import shutil

    cpus, memory = cpu_quota(), memory_mb()
    parts = ["%s %s" % (platform.system(), platform.machine()),
             "Python " + platform.python_version(),
             _cpus(cpus) if cpus else "", "%d MB memory" % memory if memory else ""]
    try:
        parts.append("%.1f GB free disk" % (shutil.disk_usage(out).free / 1e9))
    except OSError:
        pass
    parts += ["container" if in_container() else "",
              "clock " + datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")]
    return ", ".join(part for part in parts if part)


def update_note(mine: str, engine: Any) -> str:
    """"" unless the engine is a newer release than this agent."""
    def parts(version: Any) -> tuple[int, ...]:
        return tuple(int(n) for n in re.findall(r"\d+", str(version or ""))[:3])

    if len(parts(engine)) != 3 or parts(engine) <= parts(mine):
        return ""
    return ("agent %s is out of date, %s is current. %s" % (
        mine, engine,
        "Run `docker pull` before the next scan: Docker keeps using its old copy of `:latest`."
        if in_container() else "See https://github.com/sekuripy/sekuscan-agent/releases"))
