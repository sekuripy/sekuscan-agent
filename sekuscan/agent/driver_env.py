# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""Environment for Playwright's Node driver process.

The driver opens a connection to each address of a hostname in turn, IPv6
first, and waits a fixed 300 ms before trying the next one. A refused or
unreachable address does not cut that wait short, so on a dual-stack hostname
whose IPv6 side is dead (the usual case inside a container with no IPv6
route) EVERY new connection costs 300 ms. That is most of the time a probe
takes, and it is noise in every timing comparison.

The hook below remembers an IPv6 address that failed to connect and leaves it
out of later lookups for a minute, as long as the name has an IPv4 address
that has not failed too. Names, SNI and certificate checks are unchanged:
only the list of addresses to try is shorter.

The memory settings are for the same process. Each response body passes
through it once, and by default V8 lets that garbage pile up in a 16 MB young
generation and glibc keeps the freed pages, one arena per thread: 260 MB
where 130 MB does the same work in the same time.
"""

from __future__ import annotations

import os
from urllib.parse import quote

_HOOK = """
import dns from 'node:dns';
import net from 'node:net';
const TTL = 60000, dead = new Map();
const isDead = (a) => {
  const until = dead.get(a);
  if (until === undefined) return false;
  if (until > Date.now()) return true;
  dead.delete(a);
  return false;
};
const FAILED = new Set(['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH',
                        'EADDRNOTAVAIL', 'EAFNOSUPPORT', 'ETIMEDOUT']);
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  this.once('error', (e) => {
    if (e && e.syscall === 'connect' && e.address && FAILED.has(e.code)) {
      if (dead.size > 1000) dead.clear();
      dead.set(e.address, Date.now() + TTL);
    }
  });
  return connect.apply(this, args);
};
const lookup = dns.promises.lookup;
dns.promises.lookup = async function (host, options) {
  const found = await lookup.call(this, host, options);
  if (!options || options.family !== 6 || !options.all || !found.length)
    return found;
  const alive = found.filter((a) => !isDead(a.address));
  if (alive.length === found.length) return found;
  let v4 = [];
  try { v4 = await lookup.call(this, host, { all: true, family: 4 }); } catch (e) {}
  return v4.some((a) => !isDead(a.address)) ? alive : found;
};
"""

_IMPORT = "--import=data:text/javascript," + quote(_HOOK.strip(), safe="")
_MALLOC = {"MALLOC_ARENA_MAX": "2", "MALLOC_TRIM_THRESHOLD_": "131072",
           "MALLOC_MMAP_THRESHOLD_": "65536"}


def prepare() -> None:
    """Call before starting a Playwright driver. Whatever the operator has set
    already is kept."""
    options = os.environ.get("NODE_OPTIONS", "")
    if _IMPORT not in options:
        options += " " + _IMPORT
    if "--max-semi-space-size" not in options:
        options += " --max-semi-space-size=2"
    os.environ["NODE_OPTIONS"] = options.strip()
    for name, value in _MALLOC.items():
        os.environ.setdefault(name, value)
