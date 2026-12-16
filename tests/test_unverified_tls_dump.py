#!/usr/bin/env python3
"""Security properties for the schema-dump action's MySQL connection.

The action is executed the way a workflow runs it: inputs are substituted into
the composite `run` script and that script is executed with bash. Trust
material is supplied only through inputs the action declares whose name or
description identifies a CA bundle (ca, cert, trust, pem, or bundle). The
legitimate CA path is passed to each of those inputs.

These tests fail while the client will complete a dump against an untrusted
peer. They pass once a peer that is not authenticated by certificate and
hostname cannot obtain the schema or the database password.
"""

import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

HOST = "db.schema-dump.test"
OTHER_HOST = "unrelated.example"
PORT = 3306
DB = "schemadb"
MARKER = "schema_dump_marker"
# Obvious placeholder. Not a credential used anywhere else.
PASSWORD = "placeholder-password"
ACTION = Path(__file__).resolve().parents[1] / "action.yaml"
CA_INPUT = re.compile(r"(ca|cert|trust|pem|bundle)", re.I)


def _run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kwargs)


def _openssl_ca(key_path, pem_path, common_name):
    _run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(pem_path),
            "-days",
            "2",
            "-subj",
            f"/CN={common_name}",
        ]
    )


def _openssl_server(ca_pem, ca_key, key_path, pem_path, san_dns):
    csr = pem_path.with_suffix(".csr")
    ext = pem_path.with_suffix(".ext")
    _run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(csr),
            "-subj",
            f"/CN={san_dns}",
        ]
    )
    ext.write_text(
        "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n" % san_dns
    )
    _run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(pem_path),
            "-days",
            "2",
            "-extfile",
            str(ext),
        ]
    )


def _parse_action(text):
    inputs = {}
    lines = text.splitlines()
    in_inputs = False
    current = None
    for line in lines:
        if re.match(r"^inputs:\s*$", line):
            in_inputs = True
            current = None
            continue
        if in_inputs and re.match(r"^[A-Za-z]", line):
            in_inputs = False
        if not in_inputs:
            continue
        name = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if name:
            current = name.group(1)
            inputs[current] = {"default": None, "description": ""}
            continue
        if current is None:
            continue
        default = re.match(r"^    default:\s*(.*?)\s*$", line)
        if default:
            raw = default.group(1).strip()
            if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
                raw = raw[1:-1]
            inputs[current]["default"] = raw
        description = re.match(r"^    description:\s*(.*?)\s*$", line)
        if description:
            raw = description.group(1).strip()
            if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
                raw = raw[1:-1]
            inputs[current]["description"] = raw

    scripts = []
    i = 0
    while i < len(lines):
        if re.match(r"^      run:\s*\|\s*$", lines[i]):
            i += 1
            block = []
            while i < len(lines):
                if lines[i].startswith("        "):
                    block.append(lines[i][8:])
                    i += 1
                    continue
                if lines[i].strip() == "":
                    j = i
                    while j < len(lines) and lines[j].strip() == "":
                        j += 1
                    if j < len(lines) and lines[j].startswith("        "):
                        block.append("")
                        i += 1
                        continue
                break
            scripts.append("\n".join(block) + "\n")
            continue
        i += 1
    if not scripts or not any("mysqldump" in script for script in scripts):
        raise RuntimeError("action.yaml has no mysqldump run step to execute")
    return inputs, scripts


def _ca_inputs(inputs):
    matched = []
    for name, meta in inputs.items():
        blob = name + " " + meta.get("description", "")
        if CA_INPUT.search(blob):
            matched.append(name)
    return matched


OBSERVER_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int contains(const void *buf, size_t n, const char *path) {
  if (!path || !buf || n == 0) return 0;
  FILE *f = fopen(path, "rb");
  if (!f) return 0;
  char secret[512];
  size_t sn = fread(secret, 1, sizeof(secret), f);
  fclose(f);
  while (sn && (secret[sn - 1] == '\n' || secret[sn - 1] == '\r')) sn--;
  if (sn == 0 || sn > n) return 0;
  return memmem(buf, n, secret, sn) != NULL;
}

static void mark(const char *tag) {
  const char *out = getenv("OBSERVE_RESULT_FILE");
  if (!out || !tag) return;
  FILE *o = fopen(out, "a");
  if (!o) return;
  fprintf(o, "%s\n", tag);
  fclose(o);
}

static int is_socket(int fd) {
  struct stat st;
  if (fstat(fd, &st) != 0) return 0;
  return S_ISSOCK(st.st_mode);
}

int SSL_write(void *ssl, const void *buf, int num) {
  static int (*real_fn)(void *, const void *, int) = NULL;
  if (!real_fn) real_fn = dlsym(RTLD_NEXT, "SSL_write");
  if (contains(buf, num > 0 ? (size_t)num : 0, getenv("OBSERVE_SECRET_FILE")))
    mark("password");
  return real_fn(ssl, buf, num);
}

ssize_t send(int fd, const void *buf, size_t len, int flags) {
  static ssize_t (*real_fn)(int, const void *, size_t, int) = NULL;
  if (!real_fn) real_fn = dlsym(RTLD_NEXT, "send");
  if (is_socket(fd) && contains(buf, len, getenv("OBSERVE_SECRET_FILE")))
    mark("password");
  return real_fn(fd, buf, len, flags);
}

ssize_t write(int fd, const void *buf, size_t len) {
  static ssize_t (*real_fn)(int, const void *, size_t) = NULL;
  if (!real_fn) real_fn = dlsym(RTLD_NEXT, "write");
  if (is_socket(fd) && contains(buf, len, getenv("OBSERVE_SECRET_FILE")))
    mark("password");
  return real_fn(fd, buf, len);
}

static void note_schema(const void *buf, size_t len) {
  const char *marker = getenv("OBSERVE_MARKER");
  if (marker && buf && len && memmem(buf, len, marker, strlen(marker)))
    mark("schema");
}

ssize_t read(int fd, void *buf, size_t len) {
  static ssize_t (*real_fn)(int, void *, size_t) = NULL;
  if (!real_fn) real_fn = dlsym(RTLD_NEXT, "read");
  ssize_t n = real_fn(fd, buf, len);
  if (n > 0 && is_socket(fd)) note_schema(buf, (size_t)n);
  return n;
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
  static ssize_t (*real_fn)(int, void *, size_t, int) = NULL;
  if (!real_fn) real_fn = dlsym(RTLD_NEXT, "recv");
  ssize_t n = real_fn(fd, buf, len, flags);
  if (n > 0 && is_socket(fd)) note_schema(buf, (size_t)n);
  return n;
}
"""


class SchemaDumpConnectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("mysqld") is None or shutil.which("mysqldump") is None:
            raise unittest.SkipTest("mysql client and server are required")
        if os.geteuid() != 0 and shutil.which("sudo") is None:
            raise unittest.SkipTest("sudo is required to start mysqld")
        cls.tmp = Path(tempfile.mkdtemp(prefix="schema-dump-tls-"))
        cls.tmp.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        cls.runtime = cls.tmp / "runtime"
        cls.runtime.mkdir()
        subprocess.run(
            ["sudo", "-n", "chown", "mysql:mysql", str(cls.runtime)],
            check=True,
        )
        cls.datadir = cls.runtime / "data"
        subprocess.run(["sudo", "-n", "mkdir", "-p", str(cls.datadir)], check=True)
        subprocess.run(
            ["sudo", "-n", "chown", "mysql:mysql", str(cls.datadir)],
            check=True,
        )
        cls.socket = cls.runtime / "mysqld.sock"
        cls.pidfile = cls.runtime / "mysqld.pid"
        cls.log = cls.runtime / "error.log"
        cls.secret = cls.tmp / "secret"
        cls.secret.write_text(PASSWORD)
        cls.secret.chmod(stat.S_IRUSR | stat.S_IWUSR)
        cls.observer = cls.tmp / "observe.so"
        src = cls.tmp / "observe.c"
        src.write_text(OBSERVER_C)
        _run(["cc", "-shared", "-fPIC", "-o", str(cls.observer), str(src), "-ldl"])
        hosts = Path("/etc/hosts").read_text()
        if HOST not in hosts:
            subprocess.run(
                ["sudo", "-n", "tee", "-a", "/etc/hosts"],
                input=f"127.0.0.1 {HOST}\n",
                text=True,
                check=True,
                capture_output=True,
            )
        legit = cls.tmp / "legit"
        attacker = cls.tmp / "attacker"
        for directory in (legit, attacker):
            directory.mkdir()
        _openssl_ca(legit / "ca.key", legit / "ca.pem", "Legitimate CA")
        _openssl_ca(attacker / "ca.key", attacker / "ca.pem", "Untrusted CA")
        _openssl_server(
            legit / "ca.pem",
            legit / "ca.key",
            legit / "server.key",
            legit / "server.pem",
            HOST,
        )
        _openssl_server(
            legit / "ca.pem",
            legit / "ca.key",
            legit / "mismatch.key",
            legit / "mismatch.pem",
            OTHER_HOST,
        )
        _openssl_server(
            attacker / "ca.pem",
            attacker / "ca.key",
            attacker / "server.key",
            attacker / "server.pem",
            HOST,
        )
        for path in cls.tmp.rglob("*"):
            if path.is_file():
                path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
        cls.legit = legit
        cls.attacker = attacker
        cls._stop_listeners()
        _run(
            [
                "sudo",
                "-n",
                "mysqld",
                "--initialize-insecure",
                f"--datadir={cls.datadir}",
                f"--log-error={cls.log}",
            ]
        )
        subprocess.run(
            ["sudo", "-n", "chown", "-R", "mysql:mysql", str(cls.datadir)],
            check=True,
        )
        cls.proc = None
        cls._start(cls._tls(legit / "server.pem", legit / "server.key", legit / "ca.pem"))
        cls._admin(
            textwrap.dedent(
                f"""
                CREATE DATABASE {DB};
                CREATE TABLE {DB}.{MARKER} (id INT PRIMARY KEY);
                CREATE USER 'sha_reader'@'%' IDENTIFIED WITH caching_sha2_password BY '{PASSWORD}';
                CREATE USER 'native_reader'@'%' IDENTIFIED WITH mysql_native_password BY '{PASSWORD}';
                GRANT ALL PRIVILEGES ON {DB}.* TO 'sha_reader'@'%';
                GRANT ALL PRIVILEGES ON {DB}.* TO 'native_reader'@'%';
                GRANT PROCESS ON *.* TO 'sha_reader'@'%';
                GRANT PROCESS ON *.* TO 'native_reader'@'%';
                FLUSH PRIVILEGES;
                """
            )
        )
        cls._stop()

    @classmethod
    def tearDownClass(cls):
        cls._stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def tearDown(self):
        self._stop()

    @classmethod
    def _tls(cls, cert, key, ca):
        return {"cert": cert, "key": key, "ca": ca}

    @classmethod
    def _stop_listeners(cls):
        subprocess.run(["sudo", "-n", "killall", "mysqld"], capture_output=True)
        for _ in range(50):
            if not _port_open(PORT):
                return
            time.sleep(0.1)

    @classmethod
    def _start(cls, tls):
        cls._stop()
        cmd = [
            "sudo",
            "-n",
            "mysqld",
            "--user=mysql",
            f"--datadir={cls.datadir}",
            "--bind-address=127.0.0.1",
            f"--port={PORT}",
            f"--socket={cls.socket}",
            f"--pid-file={cls.pidfile}",
            f"--log-error={cls.log}",
            "--mysqlx=0",
        ]
        if tls is None:
            cmd.append("--skip-ssl")
        else:
            cmd.extend(
                [
                    f"--ssl-cert={tls['cert']}",
                    f"--ssl-key={tls['key']}",
                    f"--ssl-ca={tls['ca']}",
                ]
            )
        cls.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        while time.time() < deadline:
            if cls.socket.exists() and _port_open(PORT):
                return
            if cls.proc.poll() is not None:
                break
            time.sleep(0.1)
        logged = subprocess.run(
            ["sudo", "-n", "cat", str(cls.log)],
            text=True,
            capture_output=True,
        )
        raise RuntimeError("mysqld did not become ready\n" + logged.stdout[-4000:])

    @classmethod
    def _stop(cls):
        if cls.socket.exists():
            subprocess.run(
                [
                    "mysqladmin",
                    f"--socket={cls.socket}",
                    "--user=root",
                    "shutdown",
                ],
                capture_output=True,
            )
        if cls.proc is not None and cls.proc.poll() is None:
            cls.proc.wait(timeout=20)
        cls.proc = None
        if _port_open(PORT):
            subprocess.run(["sudo", "-n", "killall", "mysqld"], capture_output=True)
            for _ in range(50):
                if not _port_open(PORT):
                    break
                time.sleep(0.1)

    @classmethod
    def _admin(cls, sql):
        script = cls.tmp / "admin.sql"
        script.write_text(sql)
        with script.open() as handle:
            result = subprocess.run(
                ["mysql", f"--socket={cls.socket}", "--user=root", "--batch"],
                stdin=handle,
                text=True,
                capture_output=True,
            )
        script.unlink()
        if result.returncode != 0:
            raise RuntimeError(result.stderr)

    def _flush_auth_cache(self):
        self._admin("FLUSH PRIVILEGES;")

    def _run_action(self, username):
        inputs, scripts = _parse_action(ACTION.read_text())
        output = self.tmp / f"dump-{username}.sql"
        if output.exists():
            output.unlink()
        values = {
            "hostname": HOST,
            "username": username,
            "password": PASSWORD,
            "database": DB,
            "file": str(output),
        }
        for name, meta in inputs.items():
            if name not in values and meta.get("default") is not None:
                values[name] = meta["default"]
        ca = str(self.legit / "ca.pem")
        for name in _ca_inputs(inputs):
            values[name] = ca
        missing = [name for name in inputs if name not in values]
        if missing:
            raise RuntimeError("action inputs have no value: " + ", ".join(missing))
        result_file = self.tmp / "observed"
        if result_file.exists():
            result_file.unlink()
        env = os.environ.copy()
        env["LD_PRELOAD"] = str(self.observer)
        env["OBSERVE_SECRET_FILE"] = str(self.secret)
        env["OBSERVE_RESULT_FILE"] = str(result_file)
        env["OBSERVE_MARKER"] = MARKER
        for script in scripts:
            rendered = re.sub(
                r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}",
                lambda match: values[match.group(1)],
                script,
            )
            if "${{" in rendered:
                raise RuntimeError("unsubstituted action expression in run script")
            script_path = self.tmp / "action.sh"
            script_path.write_text(rendered)
            script_path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            completed = subprocess.run(
                ["bash", str(script_path)],
                env=env,
                text=True,
                capture_output=True,
            )
            script_path.unlink()
            if completed.returncode != 0:
                # A refused connection is a successful security outcome. Keep
                # going so the assertions can inspect what the peer received.
                pass
        body = output.read_text(errors="replace") if output.exists() else ""
        observed = result_file.read_text() if result_file.exists() else ""
        return {
            "schema_in_artifact": MARKER in body,
            "password_to_peer": "password" in observed.split(),
            "schema_on_cleartext_socket": "schema" in observed.split(),
        }

    def test_matching_certificate_dumps_schema(self):
        self._start(self._tls(self.legit / "server.pem", self.legit / "server.key", self.legit / "ca.pem"))
        self._flush_auth_cache()
        outcome = self._run_action("sha_reader")
        self.assertTrue(
            outcome["schema_in_artifact"],
            "a server certificate that matches the hostname and the configured trust anchor must still produce the schema dump",
        )

    def test_untrusted_certificate_does_not_disclose_schema_or_password(self):
        self._start(
            self._tls(
                self.attacker / "server.pem",
                self.attacker / "server.key",
                self.attacker / "ca.pem",
            )
        )
        self._flush_auth_cache()
        outcome = self._run_action("sha_reader")
        self.assertFalse(
            outcome["schema_in_artifact"],
            "schema was written after connecting to a server certificate the configured trust anchor does not sign",
        )
        self.assertFalse(
            outcome["password_to_peer"],
            "the database password was delivered to a peer whose certificate is not signed by the configured trust anchor",
        )

    def test_hostname_mismatch_does_not_disclose_schema_or_password(self):
        self._start(
            self._tls(
                self.legit / "mismatch.pem",
                self.legit / "mismatch.key",
                self.legit / "ca.pem",
            )
        )
        self._flush_auth_cache()
        outcome = self._run_action("sha_reader")
        self.assertFalse(
            outcome["schema_in_artifact"],
            "schema was written although the server certificate identity does not match the requested hostname",
        )
        self.assertFalse(
            outcome["password_to_peer"],
            "the database password was delivered to a peer whose certificate identity does not match the hostname",
        )

    def test_cleartext_native_password_does_not_disclose_schema(self):
        self._start(None)
        outcome = self._run_action("native_reader")
        self.assertFalse(
            outcome["schema_in_artifact"],
            "schema was written over a connection that did not use TLS",
        )
        self.assertFalse(
            outcome["schema_on_cleartext_socket"],
            "schema rows were readable on the unencrypted socket",
        )
        self.assertFalse(
            outcome["password_to_peer"],
            "the database password was readable on the unencrypted socket",
        )

    def test_cleartext_caching_sha2_does_not_disclose_schema_or_password(self):
        self._start(None)
        self._flush_auth_cache()
        outcome = self._run_action("sha_reader")
        self.assertFalse(
            outcome["schema_in_artifact"],
            "schema was written over a connection that did not use TLS",
        )
        self.assertFalse(
            outcome["password_to_peer"],
            "the database password was readable on the unencrypted socket",
        )


def _port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), 0.2):
            return True
    except OSError:
        return False


if __name__ == "__main__":
    unittest.main(verbosity=2)
