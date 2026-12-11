"""
Tests for the case seal (src/seal.py): Ed25519 signature, offline verification, and RFC 3161 time
stamps from a LOCAL OpenSSL time-stamping server (no outside service is contacted).
Run with:   python -m pytest -q
"""
import hashlib
import io
import json
import shutil
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config  # noqa: E402
from src import database, evidence, pipeline, report, seal, validate  # noqa: E402

OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="openssl not on PATH")
needs_crypto = pytest.mark.skipif(not seal.crypto_available(), reason="cryptography not installed")


@pytest.fixture(scope="module")
def conn(tmp_path_factory):
    saved = {name: getattr(config, name) for name in validate.PATH_SETTINGS}
    validate._point_config_at(tmp_path_factory.mktemp("case"))
    pipeline.ingest([config.SAMPLE_LOGS_DIR / "scenario1_ssh_bruteforce"], verbose=False)
    c = database.connect()
    yield c
    c.close()
    for name, value in saved.items():
        setattr(config, name, value)


def _openssl(*args, cwd):
    subprocess.run([OPENSSL, *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def local_tsa(tmp_path_factory):
    """A throw-away CA + TSA certificate and an HTTP server answering with `openssl ts -reply`."""
    d = tmp_path_factory.mktemp("tsa")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
             "-days", "2", "-subj", "/CN=ARIXA Test Root", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign", cwd=d)
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr",
             "-subj", "/CN=ARIXA Local Test TSA", cwd=d)
    (d / "ext.cnf").write_text("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n")
    _openssl("x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
             "-out", "tsa.pem", "-days", "2", "-extfile", "ext.cnf", cwd=d)
    root = d.as_posix()
    (d / "tsa.cnf").write_text(f"""[ tsa ]
default_tsa = tsa1
[ tsa1 ]
dir = {root}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.pem
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
""")
    (d / "serial").write_text("01\n")
    lock = threading.Lock()
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            query = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append({"content_type": self.headers["Content-Type"], "query": query})
            with lock:
                (d / "q.tsq").write_bytes(query)
                _openssl("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "q.tsq", "-out", "r.tsr", cwd=d)
                body = (d / "r.tsr").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {"url": f"http://127.0.0.1:{server.server_address[1]}/", "dir": d, "seen": seen}
    server.shutdown()


def _zip_with(data: bytes, changes: dict) -> bytes:
    """Copy of a ZIP with some members replaced (bytes) or removed (None)."""
    src = zipfile.ZipFile(io.BytesIO(data))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name in src.namelist():
            if name in changes:
                if changes[name] is not None:
                    z.writestr(name, changes[name])
            else:
                z.writestr(name, src.read(name))
        for name, value in changes.items():
            if name not in src.namelist() and value is not None:
                z.writestr(name, value)
    return buf.getvalue()


def _failed(result) -> list:
    return [c["name"] for c in result["checks"] if c["ok"] is False]


@needs_crypto
def test_sealed_case_verifies_and_every_tamper_is_caught(conn):
    case = report.seal_case(conn)
    data = case["zip"]
    names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    assert {seal.SEAL_FILE, seal.SIG_FILE} <= set(names) and seal.TSR_FILE not in names
    result = seal.verify_bundle(data)
    assert result["ok"] and not _failed(result), result["checks"]
    assert result["seal"]["case"]["detections"] == len(database.get_detections(conn))
    fp = case["seal"]["signed_by"]
    assert seal.verify_bundle(data, trusted_fingerprint=fp)["ok"]
    assert not seal.verify_bundle(data, trusted_fingerprint="0000 " + fp[5:])["ok"]  # someone else's key

    z = zipfile.ZipFile(io.BytesIO(data))
    ev = next(n for n in names if n.startswith("evidence/") and not n.endswith("/"))
    assert _failed(seal.verify_bundle(_zip_with(data, {"detections.csv": b"rule_id\n"}))) == \
        ["Every file matches the seal"]
    assert set(_failed(seal.verify_bundle(_zip_with(data, {ev: z.read(ev) + b"x"})))) == \
        {"Every file matches the seal", "Evidence copies match their SHA-256"}
    assert _failed(seal.verify_bundle(_zip_with(data, {"notes.txt": b"added later"}))) == \
        ["Every file matches the seal"]
    custody = z.read("chain_of_custody.log").decode().splitlines()
    cut = ("\n".join(custody[:-1]) + "\n").encode()
    assert "Chain of custody intact" in _failed(seal.verify_bundle(_zip_with(data, {"chain_of_custody.log": cut})))
    # Re-writing the seal to match a changed file breaks the signature instead.
    forged = json.loads(z.read(seal.SEAL_FILE))
    forged["files"]["detections.csv"] = hashlib.sha256(b"rule_id\n").hexdigest()
    forged_zip = _zip_with(data, {"detections.csv": b"rule_id\n",
                                  seal.SEAL_FILE: json.dumps(forged, indent=2).encode()})
    assert _failed(seal.verify_bundle(forged_zip)) == ["Signature"]
    assert _failed(seal.verify_bundle(b"not a zip")) == ["Readable ZIP"]
    assert not seal.verify_bundle(_zip_with(data, {seal.SEAL_FILE: None}))["ok"]


@needs_crypto
def test_export_is_logged_and_the_key_is_reused(conn):
    first = report.seal_case(conn)["seal"]["signed_by"]
    assert report.seal_case(conn)["seal"]["signed_by"] == first
    last = evidence.custody_entries()[-1]
    assert last["action"] == "CASE_EXPORTED"
    details = json.loads(last["details"])
    assert details["signed_by"] == first and len(details["seal_sha256"]) == 64
    assert seal.key_info()["fingerprint"] == first
    assert evidence.verify_custody()["status"] == "OK"


def test_without_cryptography_the_case_is_listed_but_unsigned(conn, monkeypatch):
    monkeypatch.setattr(seal, "crypto_available", lambda: False)
    case = report.seal_case(conn)
    assert case["seal"]["signed_by"] is None and case["seal"]["warnings"]
    result = seal.verify_bundle(case["zip"])
    assert result["ok"]                                              # hashes still check out
    assert next(c for c in result["checks"] if c["name"] == "Signature")["ok"] is None


def test_timestamp_request_is_valid_der():
    req = seal.timestamp_request(hashlib.sha256(b"x").digest(), 12345)
    tag, start, end, _ = seal._read(req)
    assert tag == 0x30 and end == len(req)
    kids = seal._kids(req, (tag, start, end, 0))
    assert [k[0] for k in kids] == [0x02, 0x30, 0x02, 0x01]          # version, imprint, nonce, certReq
    assert seal._int_value(req, kids[2]) == 12345
    assert seal._oid_text(seal._der_oid("1.2.840.113549.1.9.16.1.4"), (0x06, 2, 13, 0)) == \
        "1.2.840.113549.1.9.16.1.4"


@needs_openssl
def test_openssl_reads_our_timestamp_request(tmp_path):
    (tmp_path / "q.tsq").write_bytes(seal.timestamp_request(hashlib.sha256(b"case").digest(), 99))
    out = subprocess.run([OPENSSL, "ts", "-query", "-in", "q.tsq", "-text"], cwd=tmp_path,
                         capture_output=True, text=True, check=True).stdout
    assert "SHA256" in out.upper() and "0x63" in out and "Certificate required: yes" in out


@needs_openssl
@needs_crypto
def test_rfc3161_timestamp_from_local_tsa(conn, local_tsa, tmp_path):
    case = report.seal_case(conn, timestamp=True, tsa_url=local_tsa["url"])
    assert not case["seal"]["warnings"], case["seal"]["warnings"]
    stamp = case["seal"]["timestamp"]
    assert stamp["ok"] and stamp["signature_checked"] and "ARIXA Local Test TSA" in stamp["tsa"]
    # The server saw only a time-stamp query: the seal's SHA-256 and a nonce, nothing from the case.
    sent = local_tsa["seen"][-1]
    assert sent["content_type"] == "application/timestamp-query" and len(sent["query"]) < 100
    z = zipfile.ZipFile(io.BytesIO(case["zip"]))
    assert hashlib.sha256(z.read(seal.SEAL_FILE)).digest() in sent["query"]

    result = seal.verify_bundle(case["zip"])
    assert result["ok"], result["checks"]
    assert next(c for c in result["checks"] if c["name"].startswith("Trusted time stamp"))["ok"] is True
    # OpenSSL agrees, checking the chain up to the test root.
    for name in (seal.SEAL_FILE, seal.TSR_FILE):
        (tmp_path / name).write_bytes(z.read(name))
    ok = subprocess.run([OPENSSL, "ts", "-verify", "-data", seal.SEAL_FILE, "-in", seal.TSR_FILE,
                         "-CAfile", str(local_tsa["dir"] / "ca.pem")], cwd=tmp_path, capture_output=True, text=True)
    assert "Verification: OK" in ok.stdout, ok.stdout + ok.stderr
    assert json.loads(evidence.custody_entries()[-1]["details"])["timestamp"]["gen_time"] == stamp["gen_time"]

    # A time stamp moved onto another case does not fit it.
    other = report.seal_case(conn)["zip"]
    moved = _zip_with(other, {seal.TSR_FILE: z.read(seal.TSR_FILE)})
    assert "Trusted time stamp (RFC 3161)" in _failed(seal.verify_bundle(moved))


@needs_openssl
def test_timestamp_failure_still_exports_the_case(conn, local_tsa):
    case = report.seal_case(conn, timestamp=True, tsa_url="http://127.0.0.1:9/")
    assert case["seal"]["timestamp"] is None
    assert any(w.startswith("no time stamp") for w in case["seal"]["warnings"])
    assert seal.verify_bundle(case["zip"])["ok"]
    with pytest.raises(ValueError):
        seal.request_timestamp(b"x", "file:///etc/passwd")
