"""Runs urllib.parse.urlsplit over a JSON list of URLs.

    python -I scripts/oracle/python_urlsplit.py inputs.json out.json

Writes one object per input, in order, with what the split result and its
hostname, port, username and password properties return.
"""

import json
import platform
import socket
import sys
from urllib.parse import urlsplit


def one(url):
    try:
        r = urlsplit(url)
    except ValueError as e:
        return {"error": str(e)}
    out = {
        "error": None,
        "scheme": r.scheme,
        "netloc": r.netloc,
        "path": r.path,
        "query": r.query,
        "fragment": r.fragment,
        "username": r.username,
        "password": r.password,
        "hostname": r.hostname,
        "port": None,
        "portError": None,
    }
    if sys.platform == "linux" and r.hostname:
        out["numeric"] = numeric(r.hostname)
    try:
        out["port"] = r.port
    except ValueError as e:
        out["portError"] = str(e)
    return out


def numeric(host):
    """The address glibc's getaddrinfo reads the host as, without DNS."""
    try:
        infos = socket.getaddrinfo(host, None, flags=socket.AI_NUMERICHOST)
    except (socket.gaierror, UnicodeError, ValueError):
        return None
    return infos[0][4][0]


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        urls = json.load(f)
    results = [one(u) for u in urls]
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump({"version": platform.python_version(), "results": results}, f)


main()
