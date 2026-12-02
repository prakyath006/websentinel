"""Poll-based log tailer: follows new lines, reopening the file if it's rotated."""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from pathlib import Path


def tail_file(path: str | Path, poll_interval: float = 1.0) -> Iterator[str]:
    """Yield new lines appended to path forever, following rotation by inode change.

    Starts at the end of the current file (only new lines are yielded). If the
    file is replaced (log rotation), the inode changes; we reopen and start
    from the beginning of the new file.
    """
    path = Path(path)
    f = None
    inode = None
    try:
        while True:
            if f is None or not path.exists() or os.stat(path).st_ino != inode:
                if f is not None:
                    f.close()
                while not path.exists():
                    time.sleep(poll_interval)
                f = open(path, encoding="utf-8")  # noqa: SIM115 - closed on rotation/exit
                inode = os.fstat(f.fileno()).st_ino
                f.seek(0, os.SEEK_END)

            line = f.readline()
            if not line:
                time.sleep(poll_interval)
                continue
            if line.endswith("\n"):
                yield line.strip()
            else:
                # Partial write; back off and let the next poll re-read the full line.
                f.seek(f.tell() - len(line))
                time.sleep(poll_interval)
    finally:
        if f is not None:
            f.close()
