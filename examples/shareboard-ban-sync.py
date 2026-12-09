#!/usr/bin/env python3
import ast
import os
import pwd
import subprocess
from pathlib import Path

raw = subprocess.check_output(["fail2ban-client", "banned"], text=True, stderr=subprocess.DEVNULL)
items = ast.literal_eval(raw)
ips = set()
for item in items:
    if isinstance(item, dict):
        for values in item.values():
            for ip in values:
                ips.add(str(ip).strip())
text = "".join(ip + "\n" for ip in sorted(ips))
path = Path("/var/lib/shareboard/fail2ban-banned.txt")
tmp = path.with_suffix(".txt.tmp")
tmp.write_text(text, encoding="utf-8")
user = pwd.getpwnam("shareboard")
os.chown(tmp, user.pw_uid, user.pw_gid)
os.chmod(tmp, 0o644)
os.replace(tmp, path)
