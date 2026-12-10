#!/usr/bin/env python3
"""Daily consistent backup of state.db (SQLite online backup), keep the last 14."""
import glob, os, sqlite3, time

HOME = os.path.expanduser("~")
SRC = os.environ.get("NEWS_DB", f"{HOME}/news/state.db")
DEST_DIR = f"{HOME}/news/backup"
os.makedirs(DEST_DIR, exist_ok=True)
dest = f"{DEST_DIR}/state-{time.strftime('%Y%m%d-%H%M%S')}.db"
src, dst = sqlite3.connect(SRC), sqlite3.connect(dest)
with dst:
    src.backup(dst)
dst.close(); src.close()
os.chmod(dest, 0o600)
for old in sorted(glob.glob(f"{DEST_DIR}/state-*.db"))[:-14]:
    os.remove(old)
print("backup ok:", dest)
