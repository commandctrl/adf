"""JSONL readers (Suricata eve.json, adf-honeypot events): follow (tail -F semantics, survives rotation and
truncation), merge several followers, and replay."""
from __future__ import annotations

import json
import os
import time

MAX_LINE = 4 * 1024 * 1024


class EveFollower:
    """Yields parsed eve records; yields None when idle so the caller can run timers."""

    def __init__(self, path: str, from_start: bool = False, poll: float = 0.5):
        self.path, self.from_start, self.poll = path, from_start, poll
        self.stopped = False
        self.bad_lines = 0

    def stop(self):
        self.stopped = True

    def __iter__(self):
        f, ino, buf, first_open = None, None, b"", True
        try:
            while not self.stopped:
                if f is None:
                    try:
                        f = open(self.path, "rb")
                        ino = os.fstat(f.fileno()).st_ino
                        if first_open and not self.from_start:
                            f.seek(0, os.SEEK_END)
                        first_open = False  # after rotation, read the new file from its start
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
                    try:
                        rec = json.loads(line)
                        if isinstance(rec, dict):
                            yield rec
                    except ValueError:
                        self.bad_lines += 1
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


def replay(path: str):
    with open(path, "rb") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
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
