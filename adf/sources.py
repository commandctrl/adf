"""Line readers: Suricata eve.json, adf-honeypot events and proxy / load balancer / WAF logs.

Followers have tail -F semantics (survive rotation and truncation), report their read position so the engine can
checkpoint it (`run --resume`), and can be merged. Access-log lines are normalised by adf.accesslog into the same
record shape the detectors read from Suricata.

GlobFollower follows every file that matches a pattern (per-pod container logs, rotated logs, load balancer logs
synced from object storage) and reads `*.gz` files once. Unwrap strips a container runtime's framing (Kubernetes CRI
or Docker json-file) before a line is parsed.
"""
from __future__ import annotations

import glob
import gzip
import hashlib
import json
import os
import stat
import time
import zlib
from collections import OrderedDict, deque

MAX_LINE = 4 * 1024 * 1024
FP_LEN, FP_MIN, MAX_FPS = 1024, 64, 4096   # content fingerprint: first FP_LEN bytes (files under FP_MIN: none)
SKIP = object()       # a well-formed line that yields no record (part of a split entry, another stream)
STREAMS = ("stdout", "stderr")


def is_glob(path: str) -> bool:
    return any(c in path for c in "*?[")


class Unwrap:
    """Container-runtime framing -> the application's own line. One instance per file: it keeps split entries.

    cri     `<RFC 3339Nano time> <stdout|stderr> <tags> <content>`; tags are ':'-delimited, P = partial (the entry
            continues on the next line of the same stream), F = full (Kubernetes CRI logging design,
            kubelet-cri-logging.md). Pieces of a split entry are joined without a separator. Measured with conmon
            2.1.13 (podman 5.7 k8s-file, the writer CRI-O uses): a 40 KB line came as 4 x P + 1 x F of 8 KiB.
    docker  json-file driver: {"log": "<content>\\n", "stream": "stdout", "time": "..."} (Docker docs). A "log" value
            without its trailing newline is continued in the next entry. Measured with Docker 29.1: a 40 KB line came
            as entries of 16384, 16384 and 7433 bytes, only the last ending in a newline.
    Lines of a stream not in `streams` are skipped, so an access log on stdout is not mixed with stderr errors.
    """
    KINDS = ("cri", "docker")

    def __init__(self, kind: str, streams=STREAMS):
        if kind not in self.KINDS:
            raise ValueError(f"unknown wrap {kind!r}")
        self.kind, self.streams = kind, frozenset(streams)
        self.parts: dict = {}          # stream -> pieces of an entry that has not ended yet
        self.sizes: dict = {}

    def __call__(self, line: str):
        """-> the content (str), SKIP, or None if the line is not in this framing."""
        if self.kind == "cri":
            f = line.split(" ", 3)
            if len(f) < 3 or f[1] not in STREAMS:
                return None
            stream, content, partial = f[1], (f[3] if len(f) > 3 else ""), "P" in f[2].split(":")
        else:
            try:
                rec = json.loads(line)
            except ValueError:
                return None
            if not isinstance(rec, dict) or not isinstance(rec.get("log"), str) or rec.get("stream", "stdout") not in STREAMS:
                return None
            stream, content = rec.get("stream", "stdout"), rec["log"]
            partial = not content.endswith("\n")
            if not partial:
                content = content[:-1].rstrip("\r")
        if stream not in self.streams:
            return SKIP
        if partial:
            size = self.sizes.get(stream, 0) + len(content)
            if size > MAX_LINE:
                self.parts.pop(stream, None)
                self.sizes.pop(stream, None)
                return None
            self.parts.setdefault(stream, []).append(content)
            self.sizes[stream] = size
            return SKIP
        if stream in self.parts:
            content = "".join(self.parts.pop(stream)) + content
            self.sizes.pop(stream, None)
        return content


def decode(line: bytes, parse: str = "json", unwrap=None, transform=None):
    """One raw line -> record (dict, str, or a list of records from `transform`), SKIP, or None (malformed).
    Raises ValueError on JSON that does not parse."""
    if unwrap is None and parse == "json":
        rec = json.loads(line)
    else:
        rec = line.decode("utf-8", "replace").rstrip("\r\n")
        if unwrap is not None:
            rec = unwrap(rec)
            if rec is None or rec is SKIP:
                return rec
        if parse == "json":
            rec = json.loads(rec)
    if parse == "json" and not isinstance(rec, dict):
        return None
    return transform(rec) if transform else rec


def _records(rec):
    """A decoded record, or each record of a list (a transform may emit a request and a WAF alert)."""
    if isinstance(rec, list):
        for r in rec:
            if isinstance(r, dict):
                yield r
    else:
        yield rec


class EveFollower:
    """Yields parsed records (parse="json": dicts; parse="text": str lines); yields None when idle so the caller can
    run timers. `resume={"inode": .., "offset": ..}` continues where a checkpoint left off if the file is the same
    one (same inode, not shorter); otherwise the file is read from the start so nothing is skipped."""

    def __init__(self, path: str, from_start: bool = False, poll: float = 0.5, parse: str = "json", resume=None,
                 transform=None, unwrap=None):
        self.path, self.from_start, self.poll, self.parse = path, from_start, poll, parse
        self.resume, self.transform, self.unwrap = resume, transform, unwrap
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
            except (TypeError, ValueError, OSError, AttributeError):
                return
        if not self.from_start:
            f.seek(0, os.SEEK_END)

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
                        rec = decode(line, self.parse, self.unwrap, self.transform)
                    except ValueError:
                        self.bad_lines += 1
                        continue
                    if rec is SKIP:
                        continue
                    if rec is None:
                        self.bad_lines += 1
                        continue
                    self.last_record = time.monotonic()
                    yield from _records(rec)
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


class GlobFollower:
    """Every file matching a glob pattern (`**` recurses), e.g. per-pod container logs or load balancer logs synced
    from object storage.

    Files are tracked by identity (device + inode), so a rotated file that shows up under another matching name is
    continued, not read twice, and a file that stops matching is read to its end before it is closed. Plain files
    are tailed. A file that is a copy of content already read (logrotate copytruncate, or a compressed rotation
    such as access.log.2.gz) is recognised by a fingerprint of its first bytes and continued where that content
    was left, instead of read again. `*.gz` files are read once, whole, after they stop changing for `settle_s` (object-storage deliveries
    are complete files), with `max_gz_bytes` of decompressed data per file at most (compression bombs). At most
    `max_open` plain files are followed at once; the rest are counted in `stats["over_open_limit"]`.

    First scan: existing files are read from their end (gz files skipped) unless `from_start`; with `resume` (this
    follower's own `pos` from a checkpoint) known files continue at their offsets, finished gz files are skipped, and
    files that appeared while ADF was down are read whole. Yields records, or None when idle (like EveFollower).

    documents=True: every file, plain or gz, is one complete document delivered once (AWS CloudTrail writes one
    JSON object per file): it is read whole when it has settled, at most max_gz_bytes, and handed to `transform`
    in one piece."""

    def __init__(self, pattern: str, from_start: bool = False, poll: float = 0.5, parse: str = "text", resume=None,
                 transform=None, wrap=None, streams=STREAMS, rescan_s: float = 5.0, max_gz_bytes: int = 1 << 30,
                 max_open: int = 256, settle_s: float = 2.0, burst: int = 500, documents: bool = False):
        self.documents = documents
        self.pattern, self.from_start, self.poll, self.parse, self.transform = pattern, from_start, poll, parse, transform
        self.wrap, self.streams = wrap, tuple(streams)
        self.rescan_s, self.max_gz_bytes, self.max_open = rescan_s, max_gz_bytes, max_open
        self.settle_s, self.burst = settle_s, burst
        r = resume if isinstance(resume, dict) and isinstance(resume.get("files"), dict) else None
        self._resume_files = dict(r["files"]) if r else None
        self._resume_gz = set(r.get("gz_done") or []) if r else None
        self.fps: OrderedDict = OrderedDict()   # (n, sha256 of a content's first n bytes) -> bytes read of it
        for item in ((r or {}).get("fps") or [])[-MAX_FPS:]:
            try:
                n, digest, off = item
                self.fps[(int(n), str(digest))] = int(off)
            except (TypeError, ValueError):
                continue
        self.files: dict = {}                 # identity -> {"path", "f", "offset", "buf", "unwrap", "gone", "fp"}
        self.gz_done: dict = {}               # identity of a finished gz file -> path
        self.gz_queue: deque = deque()
        self._queued: set = set()
        self._gz_iter = None
        self.stopped = False
        self.bad_lines = 0
        self.last_record = 0.0
        self.stats = {"files_followed": 0, "over_open_limit": 0, "gz_read": 0, "gz_truncated": 0, "gz_errors": 0,
                      "unreadable": 0, "copies_continued": 0, "gz_continued": 0}

    def stop(self):
        self.stopped = True

    @property
    def pos(self) -> dict:
        return {"glob": self.pattern, "files": {i: e["offset"] for i, e in self.files.items()},
                "gz_done": list(self.gz_done)[-50000:], "fps": [[n, d, off] for (n, d), off in self.fps.items()]}

    # ---- content fingerprints (rotation by copy or compression) ---------------------------------------------------
    def _seen_offset(self, head: bytes) -> int:
        """How much of the content that starts with `head` was already read (0 if unknown)."""
        for n in sorted({k[0] for k in self.fps}, reverse=True):
            if len(head) >= n:
                off = self.fps.get((n, hashlib.sha256(head[:n]).hexdigest()))
                if off is not None:
                    return off
        return 0

    def _note_progress(self, ent: dict) -> None:
        """Record how far this file's content has been read, keyed by a fingerprint of its first bytes."""
        if ent["fp"] is None or ent["fp"][0] < FP_LEN:
            f = ent["f"]
            here = f.tell()
            f.seek(0)
            head = f.read(FP_LEN)
            f.seek(here)
            if len(head) < FP_MIN:
                return
            key = (len(head), hashlib.sha256(head).hexdigest())
            if ent["fp"] is not None and ent["fp"] != key:
                self.fps.pop(ent["fp"], None)
            ent["fp"] = key
        self.fps[ent["fp"]] = ent["offset"]
        self.fps.move_to_end(ent["fp"])
        while len(self.fps) > MAX_FPS:
            self.fps.popitem(last=False)

    @staticmethod
    def _identity(st, gz: bool, path: str) -> str:
        if not st.st_ino:                     # a filesystem without inode numbers: fall back to the name
            base = "path:" + path
        else:
            base = f"{st.st_dev}:{st.st_ino}"
        return f"{base}:{st.st_size}:{st.st_mtime_ns}" if gz else base

    def _unwrapper(self):
        return Unwrap(self.wrap, self.streams) if self.wrap else None

    # ---- discovery ---------------------------------------------------------------------------------------------
    def _scan(self, first: bool) -> None:
        try:
            paths = sorted(glob.glob(self.pattern, recursive=True))
        except (OSError, ValueError):
            paths = []
        present, fresh_gz, over = set(), [], 0
        now = time.time()
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            gz = p.endswith(".gz") or self.documents        # read-once files: compressed, or whole documents
            ident = self._identity(st, gz, p)
            present.add(ident)
            if gz:
                if ident in self.gz_done or ident in self._queued:
                    continue
                if first and (ident in self._resume_gz if self._resume_gz is not None else not self.from_start):
                    self.gz_done[ident] = p   # finished before the restart, or history when starting at the end
                    continue
                if now - st.st_mtime >= self.settle_s:
                    fresh_gz.append((st.st_mtime, p, ident))
                continue
            ent = self.files.get(ident)
            if ent is not None:
                ent["path"], ent["gone"] = p, False
                continue
            if len(self.files) >= self.max_open:
                over += 1
                continue
            if first and self._resume_files is not None:
                off = self._resume_files.get(ident, 0)
                off = off if isinstance(off, int) and 0 <= off <= st.st_size else 0
            elif first and not self.from_start:
                off = st.st_size
            else:
                off = 0                       # appeared after the start: all of it is new
            try:
                f = open(p, "rb")
                if self._identity(os.fstat(f.fileno()), False, p) != ident:
                    f.close()                 # replaced between stat and open: pick it up on the next scan
                    present.discard(ident)
                    continue
                if off == 0 and self.fps:     # a copy of content already read (copytruncate): continue it
                    off = min(self._seen_offset(f.read(FP_LEN)), st.st_size)
                    self.stats["copies_continued"] += bool(off)
                f.seek(off)
            except OSError:
                self.stats["unreadable"] += 1
                continue
            ent = {"path": p, "f": f, "offset": off, "buf": b"", "unwrap": self._unwrapper(), "gone": False, "fp": None}
            self.files[ident] = ent
            if off:
                self._note_progress(ent)      # skipped history counts as read for later copies of it
        for ident, ent in self.files.items():
            if ident not in present:
                ent["gone"] = True            # rotated away or deleted: read to its end, then close
        for _, p, ident in sorted(fresh_gz):
            self.gz_queue.append((ident, p))
            self._queued.add(ident)
        for ident in [i for i in self.gz_done if i not in present]:
            del self.gz_done[ident]           # bound memory: forget finished files that are no longer there
        self.stats["files_followed"], self.stats["over_open_limit"] = len(self.files), over

    # ---- reading -------------------------------------------------------------------------------------------------
    def _emit(self, line: bytes, unwrap):
        try:
            rec = decode(line, self.parse, unwrap, self.transform)
        except ValueError:
            self.bad_lines += 1
            return
        if rec is SKIP:
            return
        if rec is None:
            self.bad_lines += 1
            return
        self.last_record = time.monotonic()
        yield from _records(rec)

    def _read_plain(self, ident: str, limit: int):
        ent = self.files[ident]
        f, n = ent["f"], 0
        while n < limit and not self.stopped:
            line = f.readline(MAX_LINE + 1)
            if not line:
                try:
                    size = os.fstat(f.fileno()).st_size
                except OSError:
                    size = None
                if size is not None and size < f.tell():      # truncated in place (copytruncate)
                    f.seek(0)
                    ent["buf"], ent["offset"], ent["fp"] = b"", 0, None
                    continue
                if ent["gone"]:
                    f.close()
                    del self.files[ident]
                return
            if not line.endswith(b"\n"):
                ent["buf"] += line            # still being written (or longer than MAX_LINE)
                if len(ent["buf"]) > MAX_LINE:
                    ent["buf"] = b""
                    self.bad_lines += 1
                continue
            line, ent["buf"] = ent["buf"] + line, b""
            ent["offset"] = f.tell()
            self._note_progress(ent)
            n += 1
            yield from self._emit(line, ent["unwrap"])

    def _read_doc(self, ident: str, path: str):
        """One whole document (plain or gz), at most max_gz_bytes; a larger one is counted and skipped."""
        done = False
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rb") as f:
                data = f.read(self.max_gz_bytes + 1)
            done = True
            if len(data) > self.max_gz_bytes:
                self.stats["gz_truncated"] += 1
            else:
                yield from self._emit(data, None)
        except (OSError, EOFError, zlib.error):
            self.stats["gz_errors"] += 1
            done = True
        finally:
            self._queued.discard(ident)
            if done:
                self.gz_done[ident] = path
                self.stats["gz_read"] += 1

    def _read_gz(self, ident: str, path: str):
        if self.documents:
            yield from self._read_doc(ident, path)
            return
        done, total, unwrap = False, 0, self._unwrapper()
        try:
            with gzip.open(path, "rb") as g:
                total = self._seen_offset(g.read(FP_LEN)) if self.fps else 0
                self.stats["gz_continued"] += bool(total)     # a compressed rotation of content already read
                g.seek(total)                 # rewinds, then decompresses up to the first unread byte
                while not self.stopped:
                    line = g.readline(MAX_LINE + 1)
                    if not line:
                        done = True
                        break
                    total += len(line)
                    if total > self.max_gz_bytes:
                        self.stats["gz_truncated"] += 1
                        done = True
                        break
                    if not line.endswith(b"\n") and len(line) > MAX_LINE:
                        self.bad_lines += 1
                        continue
                    yield from self._emit(line, unwrap)
        except (OSError, EOFError, zlib.error):   # not gzip, truncated or corrupt
            self.stats["gz_errors"] += 1
            done = True
        finally:
            self._queued.discard(ident)
            if done:                          # interrupted reads are not marked done: a resume reads them again
                self.gz_done[ident] = path
                self.stats["gz_read"] += 1

    def __iter__(self):
        next_scan, first = 0.0, True
        try:
            while not self.stopped:
                if time.monotonic() >= next_scan:
                    self._scan(first)
                    first = False
                    next_scan = time.monotonic() + self.rescan_s
                busy = False
                for ident in list(self.files):            # plain files first: what is still unread in an open
                    for rec in self._read_plain(ident, self.burst):   # file counts before a compressed copy of it
                        busy = True
                        yield rec
                if self._gz_iter is None and self.gz_queue:
                    ident, path = self.gz_queue.popleft()
                    self._gz_iter = self._read_gz(ident, path)
                if self._gz_iter is not None:
                    for _ in range(self.burst):          # one gz file at a time, a slice per round
                        try:
                            rec = next(self._gz_iter)
                        except StopIteration:
                            self._gz_iter = None
                            busy = True
                            break
                        busy = True
                        yield rec
                if not busy:
                    yield None
                    time.sleep(self.poll)
        finally:
            if self._gz_iter is not None:
                self._gz_iter.close()
            for ent in self.files.values():
                ent["f"].close()


def replay(path: str, parse: str = "json", transform=None, wrap=None, streams=STREAMS, documents: bool = False):
    """Every record of one saved file (`*.gz` is decompressed), for `adf replay` and evaluation. documents=True: the
    whole file is one document (see GlobFollower)."""
    unwrap = Unwrap(wrap, streams) if wrap else None
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as f:
        for line in ([f.read()] if documents else f):
            try:
                rec = decode(line, parse, unwrap, transform)
            except ValueError:
                continue
            if rec is None or rec is SKIP:
                continue
            for r in _records(rec):
                if isinstance(r, dict):
                    yield r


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
