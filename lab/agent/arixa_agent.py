#!/usr/bin/env python3
"""
arixa_agent.py - stream log lines from a server to ARIXA while they are being written.

Standard library only, so it runs on any server with Python 3.8+.

  Follow live files (like `tail -F`; survives log rotation and truncation):
      python3 arixa_agent.py --url http://arixa:8000 --token TOKEN \
          --follow /var/log/auth.log=db01/auth.log --follow /var/log/nginx/access.log=db01/access.log

  Replay a saved log as if it were live (a backup for demos without Docker):
      python3 arixa_agent.py --url ... --token ... --replay old_auth.log=db01/auth.log --rate 20

Only complete lines are sent, as the raw bytes written on disk (ARIXA hashes them on arrival).
The server's time zone goes with every batch; the agent never rewrites a timestamp.
If ARIXA cannot be reached, lines wait in memory (up to --max-buffer bytes) and are sent later.
"""
import argparse
import os
import sys
import socket
import time
import urllib.error
import urllib.request

try:
    from zoneinfo import ZoneInfo        # noqa: F401  (only to show a clear error for a bad --tz)
except ImportError:                      # Python < 3.9
    ZoneInfo = None


def local_zone() -> str:
    if os.environ.get("TZ"):
        return os.environ["TZ"]
    try:
        return open("/etc/timezone").read().strip() or "UTC"
    except OSError:
        return "UTC"


class Sender:
    def __init__(self, url, token, host, tz, skew, max_buffer):
        self.url = url.rstrip("/") + "/api/live/ingest/"
        self.token, self.host, self.tz, self.skew = token, host, tz, skew
        self.max_buffer = max_buffer
        self.pending = {}                 # source -> bytes waiting to be sent
        self.sent_lines = 0
        self.down_since = None

    def add(self, source, data: bytes):
        buf = self.pending.get(source, b"") + data
        if len(buf) > self.max_buffer:   # ARIXA down for a long time: keep the newest lines
            cut = buf.find(b"\n", len(buf) - self.max_buffer)
            buf = buf[cut + 1:]
            print(f"[agent] buffer full for {source}; oldest lines dropped", file=sys.stderr)
        self.pending[source] = buf

    def _post(self, source, body: bytes) -> bool:
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/octet-stream",
            "X-Arixa-Source": source, "X-Arixa-Host": self.host, "X-Arixa-Timezone": self.tz,
            "X-Arixa-Skew": str(self.skew)})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                r.read()
            if self.down_since:
                print(f"[agent] ARIXA reachable again after {time.time() - self.down_since:.0f} s")
                self.down_since = None
            return True
        except urllib.error.HTTPError as e:
            if e.code in (400, 401, 403, 413):          # will never succeed: say why and drop it
                print(f"[agent] ARIXA refused {source}: {e.code} {e.read()[:200]!r}", file=sys.stderr)
                return True
        except (urllib.error.URLError, OSError):
            pass
        if not self.down_since:
            self.down_since = time.time()
            print(f"[agent] cannot reach {self.url}; keeping lines and retrying", file=sys.stderr)
        return False

    def flush(self, chunk=512 * 1024):
        for source in list(self.pending):
            buf = self.pending[source]
            while buf:
                cut = buf.rfind(b"\n", 0, chunk) + 1 if len(buf) > chunk else len(buf)
                if cut <= 0:
                    cut = len(buf)
                body = buf[:cut]
                if not self._post(source, body):
                    break
                self.sent_lines += body.count(b"\n")
                buf = buf[cut:]
            self.pending[source] = buf

    def heartbeat(self):
        for source in self.sources:
            if not self.pending.get(source):
                self._post(source, b"")


class Follower:
    """Reads new complete lines from one file, following rotation (new inode) and truncation."""

    def __init__(self, path, source, from_start=True):
        self.path, self.source = path, source
        self.f, self.inode, self.partial = None, None, b""
        self.from_start = from_start

    def _open(self):
        try:
            f = open(self.path, "rb")
        except OSError:
            return False
        st = os.fstat(f.fileno())
        if not self.from_start and self.f is None and self.inode is None:
            f.seek(0, os.SEEK_END)
        self.f, self.inode = f, st.st_ino
        return True

    def read(self) -> bytes:
        if self.f is None and not self._open():
            return b""
        out = self.partial + self.f.read()
        try:
            st = os.stat(self.path)
            if st.st_ino != self.inode:                    # rotated: finish the old file, then switch
                out += self.f.read()
                self.f.close()
                self.f = None
                self.from_start = True
                self._open()
            elif st.st_size < self.f.tell():               # truncated (copytruncate)
                self.f.seek(0)
        except OSError:
            pass
        cut = out.rfind(b"\n") + 1
        self.partial = out[cut:]
        return out[:cut]


def parse_pairs(items):
    pairs = []
    for item in items or []:
        path, sep, source = item.partition("=")
        if not sep or "/" not in source:
            sys.exit(f"--follow/--replay need PATH=host/logname, got {item!r}")
        pairs.append((path, source))
    return pairs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default=os.environ.get("ARIXA_URL", "http://host.docker.internal:8000"))
    ap.add_argument("--token", default=os.environ.get("ARIXA_LIVE_TOKEN"))
    ap.add_argument("--host", default=os.environ.get("ARIXA_HOST") or socket.gethostname())
    ap.add_argument("--tz", default=local_zone(), help="time zone the log is written in (default: this server's)")
    ap.add_argument("--skew", type=int, default=0, help="known clock error in seconds (normally 0)")
    ap.add_argument("--follow", action="append", help="PATH=host/logname, may repeat")
    ap.add_argument("--replay", action="append", help="PATH=host/logname, sends a saved file at --rate")
    ap.add_argument("--rate", type=float, default=10.0, help="replay speed in lines per second")
    ap.add_argument("--from-end", action="store_true", help="skip what is already in the file")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--max-buffer", type=int, default=8 * 1024 * 1024)
    a = ap.parse_args()
    if not a.token:
        sys.exit("no token: pass --token or set ARIXA_LIVE_TOKEN")

    sender = Sender(a.url, a.token, a.host, a.tz, a.skew, a.max_buffer)
    follows = [Follower(p, s, not a.from_end) for p, s in parse_pairs(a.follow)]
    replays = [(open(p, "rb"), s) for p, s in parse_pairs(a.replay)]
    sender.sources = [f.source for f in follows] + [s for _, s in replays]
    if not sender.sources:
        sys.exit("nothing to send: use --follow or --replay")
    print(f"[agent] {a.host} ({a.tz}) -> {sender.url}: {', '.join(sender.sources)}", flush=True)

    last_beat = 0.0
    while True:
        for f in follows:
            data = f.read()
            if data:
                sender.add(f.source, data)
        for i, (fh, source) in enumerate(replays):
            n = max(1, int(a.rate * a.interval))
            lines = [fh.readline() for _ in range(n)]
            data = b"".join(l if l.endswith(b"\n") else l + b"\n" for l in lines if l)
            if data:
                sender.add(source, data)
        sender.flush()
        if time.time() - last_beat >= 10:
            sender.heartbeat()                 # lets the dashboard show the server is alive
            last_beat = time.time()
        if replays and all(fh.tell() == os.fstat(fh.fileno()).st_size for fh, _ in replays) and not follows \
                and not any(sender.pending.values()):
            print(f"[agent] replay finished: {sender.sent_lines} lines sent", flush=True)
            return
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
