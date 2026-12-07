"""Line readers: Suricata eve.json, adf-honeypot events and proxy/gateway access logs.

Followers have tail -F semantics (survive rotation and truncation), report their read position so the engine can
checkpoint it (`run --resume`), and can be merged. Access-log lines are normalised by adf.accesslog into the same
record shape the detectors read from Suricata.
"""
from __future__ import annotations

import json
import os
import time

MAX_LINE = 4 * 1024 * 1024


class EveFollower:
    """Yields parsed records (parse="json": dicts; parse="text": str lines); yields None when idle so the caller can
    run timers. `resume={"inode": .., "offset": ..}` continues where a checkpoint left off if the file is the same
    one (same inode, not shorter); otherwise the file is read from the start so nothing is skipped."""

    def __init__(self, path: str, from_start: bool = False, poll: float = 0.5, parse: str = "json", resume=None,
                 transform=None):
        self.path, self.from_start, self.poll, self.parse = path, from_start, poll, parse
        self.resume, self.transform = resume, transform
        self.stopped = False
        self.bad_lines = 0
        self.pos = None                       # {"inode", "offset"} just after the last complete line handed out
        self.last_record = 0.0                # monotonic time of the last record (sensor heartbeat)

    def stop(self):
        self.stopped = True

    def _open_position(self, f, ino) -> None:
        r = self.resume
        if r:
            self.resume = None
            try:
                size = os.fstat(f.fileno()).st_size
                if int(r.get("inode", -1)) == ino and 0 <= int(r.get("offset", -1)) <= size:
                    f.seek(int(r["offset"]))
                return                        # resumed - or a different/shorter file: read it from the start
            except (TypeError, ValueError, OSError):
                return
        if not self.from_start:
            f.seek(0, os.SEEK_END)

    def _decode(self, line: bytes):
        if self.parse == "text":
            rec = line.decode("utf-8", "replace").rstrip("\r\n")
        else:
            rec = json.loads(line)
            if not isinstance(rec, dict):
                return None
        return self.transform(rec) if self.transform else rec

    def __iter__(self):
        f, ino, buf, first_open = None, None, b"", True
        try:
            while not self.stopped:
                if f is None:
                    try:
                        f = open(self.path, "rb")
                        ino = os.fstat(f.fileno()).st_ino
                        if first_open:
                            self._open_position(f, ino)
                        first_open = False    # after rotation, read the new file from its start
                    except FileNotFoundError:
                        yield None
                        time.sleep(self.poll)
                        continue
                line = f.readline()
                if line:
                    if not line.endswith(b"\n"):
                        buf += line
                        if len(buf) > MAX_LINE:
                            buf, self.bad_lines = b"", self.bad_lines + 1
                        continue
                    line, buf = buf + line, b""
                    self.pos = {"inode": ino, "offset": f.tell()}
                    try:
                        rec = self._decode(line)
                    except ValueError:
                        self.bad_lines += 1
                        continue
                    if rec is None:
                        self.bad_lines += 1
                        continue
                    self.last_record = time.monotonic()
                    yield rec
                    continue
                try:
                    st = os.stat(self.path)
                except FileNotFoundError:
                    st = None
                if st is None or st.st_ino != ino or st.st_size < f.tell():
                    f.close()
                    f, buf = None, b""
                    continue
                yield None
                time.sleep(self.poll)
        finally:  # also runs when an abandoned generator is closed or garbage-collected
            if f:
                f.close()


def replay(path: str, parse: str = "json", transform=None):
    with open(path, "rb") as f:
        for line in f:
            try:
                rec = line.decode("utf-8", "replace").rstrip("\r\n") if parse == "text" else json.loads(line)
            except ValueError:
                continue
            if transform:
                rec = transform(rec)
            if isinstance(rec, dict):
                yield rec


class Merged:
    """Round-robin over several followers; yields None only when all of them are idle."""

    def __init__(self, *followers, burst: int = 500):
        self.followers, self.burst = followers, burst

    def stop(self):
        for f in self.followers:
            f.stop()

    def __iter__(self):
        its = [iter(f) for f in self.followers]
        try:
            yield from self._loop(its)
        finally:
            for it in its:
                it.close()

    def _loop(self, its):
        while True:
            idle = True
            for it in list(its):
                for _ in range(self.burst):
                    try:
                        rec = next(it)
                    except StopIteration:
                        its.remove(it)
                        break
                    if rec is None:
                        break
                    idle = False
                    yield rec
            if not its:
                return
            if idle:
                yield None
