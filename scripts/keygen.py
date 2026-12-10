import os
import sys
from pathlib import Path

from app.core.keys import KeyStore


def write_key(path: Path, uid: int | None = None) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "wb") as handle:
        handle.write(KeyStore.generate().private_pem)
    if uid is not None:
        os.chown(path, uid, -1)
    return True


if __name__ == "__main__":
    write_key(Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else None)
