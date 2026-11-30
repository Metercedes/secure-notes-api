"""Check the packaged application's HTTP controls on an ephemeral loopback listener."""

import base64
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def check(jar):
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as log:
        environment = dict(os.environ, SERVER_ADDRESS="127.0.0.1", SERVER_PORT="0",
                           SECURITY_JWT_SECRET=base64.b64encode(secrets.token_bytes(48)).decode())
        environment.update(DB_URL="jdbc:h2:mem:verification;MODE=PostgreSQL;DB_CLOSE_DELAY=-1", DB_USERNAME="sa", DB_PASSWORD="")
        process = subprocess.Popen(["java", "-jar", str(jar.resolve())], cwd=folder, env=environment,
                                   stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and process.poll() is None:
                output = os.pread(log.fileno(), os.fstat(log.fileno()).st_size, 0)
                match = re.search(rb"Tomcat started on port (\d+)", output)
                if match:
                    exercise("http://127.0.0.1:" + match[1].decode())
                    return
                time.sleep(0.2)
            raise RuntimeError("The packaged application did not start within 90 seconds")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def exercise(base):
    cookies = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies))
    password = secrets.token_urlsafe(24) + "aA1!"

    def call(path, status, payload=None, headers=None, method=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            response = opener.open(req, timeout=8)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            if response.status != status:
                raise AssertionError(f"{req.get_method()} {path}: expected {status}, got {response.status}")
            if response.headers.get("X-Content-Type-Options") != "nosniff":
                raise AssertionError("Missing nosniff response header")
            if not response.headers.get("Content-Security-Policy"):
                raise AssertionError("Missing Content-Security-Policy")
            print(f"{req.get_method()} {path} -> {status}")
            return json.loads(response.read() or b"null")

    call("/api/notes", 401)
    tokens = call("/api/auth/register", 201, {"username": "reviewer", "email": "reviewer@example.test",
                                               "password": password})
    headers = {"Authorization": "Bearer " + tokens["accessToken"]}
    note = call("/api/notes", 201, {"title": "Synthetic note", "content": "First draft"}, headers)
    path = "/api/notes/" + str(note["id"])
    call(path, 200, {"content": "Revised"}, headers, "PATCH")
    if call(path, 200, headers=headers)["content"] != "Revised":
        raise AssertionError("Edited note was not persisted")
    rotated = call("/api/auth/refresh", 200, {"refreshToken": tokens["refreshToken"]})
    call("/api/auth/logout", 204, headers={"Authorization": "Bearer " + rotated["accessToken"]}, method="POST")
    call("/api/auth/refresh", 401, {"refreshToken": rotated["refreshToken"]})

if __name__ == "__main__":
    check(Path(sys.argv[1]))
