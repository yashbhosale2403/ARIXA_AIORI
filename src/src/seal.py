"""
seal.py - sign every case ZIP and, if the analyst asks, get a trusted time stamp for it.

A case ZIP can be changed after it leaves the tool. The seal makes any change visible:

  case_seal.json   what the case held when it was exported: the SHA-256 of every file in the ZIP,
                   the evidence manifest, the chain-of-custody head and the case numbers.
  case_seal.sig    Ed25519 signature of case_seal.json with this installation's key (the public
                   key and its fingerprint are inside case_seal.json).
  case_seal.tsr    optional RFC 3161 time-stamp response from a time-stamping authority (TSA)
                   for the SHA-256 of case_seal.json: independent proof the seal existed then.

Privacy: the time stamp is OFF unless the analyst turns it on. Then only the 32-byte SHA-256 of
case_seal.json (plus a random number) is sent to the TSA. No log line, file or name leaves the machine.

Scope: this supports the integrity and provenance of the analyst's own work. It is not a forensic
certification, and a valid seal does not mean the findings are right.

Signing needs the `cryptography` package (already installed with google-genai); without it the seal
still lists every hash, unsigned. The RFC 3161 request and response are built and read here with a
small DER encoder/decoder, so no extra package is needed for the time stamp either.
"""
import base64
import hashlib
import io
import json
import os
import secrets
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import config
from src import evidence

SEAL_FILE, SIG_FILE, TSR_FILE = "case_seal.json", "case_seal.sig", "case_seal.tsr"
SEAL_FILES = (SEAL_FILE, SIG_FILE, TSR_FILE)
FORMAT = "arixa-case-seal/1"


# ---------------------------------------------------------------------------
# Signing key (Ed25519)
# ---------------------------------------------------------------------------
def crypto_available() -> bool:
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        return False


def _key_path() -> Path:
    return Path(os.environ.get("ARIXA_SIGNING_KEY") or config.SIGNING_KEY_PATH)


def _raw_public(public_key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(raw_public: bytes) -> str:
    """SHA-256 of the raw public key, shown in groups of four so people can read it out."""
    h = hashlib.sha256(raw_public).hexdigest()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def signing_key(create: bool = True):
    """This installation's Ed25519 private key (made on first use), or None if it cannot be had."""
    if not crypto_available():
        return None
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    path = _key_path()
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    if not create:
        return None
    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    evidence.log_custody("SIGNING_KEY_CREATED", {"algorithm": "Ed25519",
                                                 "fingerprint": fingerprint(_raw_public(key.public_key()))})
    return key


def key_info() -> dict | None:
    """{"algorithm", "fingerprint", "path"} of the existing key, without creating one."""
    try:
        key = signing_key(create=False)
    except (ValueError, OSError):
        return None
    if key is None:
        return None
    return {"algorithm": "Ed25519", "fingerprint": fingerprint(_raw_public(key.public_key())),
            "path": str(_key_path())}


# ---------------------------------------------------------------------------
# Minimal DER (just what RFC 3161 needs)
# ---------------------------------------------------------------------------
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
HASHES = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256",
          "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(n: int) -> bytes:
    return _tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big"))


def _der_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, bytes(body))


def _read(data: bytes, pos: int = 0):
    """One element at `pos` -> (tag, content start, content end, element start)."""
    if pos + 2 > len(data):
        raise ValueError("DER data ends early")
    tag, n, head = data[pos], data[pos + 1], pos
    pos += 2
    if tag & 0x1F == 0x1F:
        raise ValueError("unexpected multi-byte DER tag")
    if n & 0x80:
        k = n & 0x7F
        if not 0 < k <= 4:
            raise ValueError("unsupported DER length")
        n = int.from_bytes(data[pos:pos + k], "big")
        pos += k
    if pos + n > len(data):
        raise ValueError("DER element runs past the end")
    return tag, pos, pos + n, head


def _kids(data: bytes, el) -> list:
    out, pos = [], el[1]
    while pos < el[2]:
        k = _read(data, pos)
        out.append(k)
        pos = k[2]
    return out


def _oid_text(data: bytes, el) -> str:
    raw = data[el[1]:el[2]]
    parts, n = [raw[0] // 40, raw[0] % 40], 0
    for b in raw[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def _int_value(data: bytes, el) -> int:
    return int.from_bytes(data[el[1]:el[2]], "big", signed=True)


# ---------------------------------------------------------------------------
# RFC 3161 time stamp
# ---------------------------------------------------------------------------
def timestamp_request(digest: bytes, nonce: int) -> bytes:
    """TimeStampReq: version 1, SHA-256 message imprint, nonce, and 'send your certificate'."""
    algorithm = _tlv(0x30, _der_oid(OID_SHA256) + b"\x05\x00")
    imprint = _tlv(0x30, algorithm + _tlv(0x04, digest))
    return _tlv(0x30, _der_int(1) + imprint + _der_int(nonce) + b"\x01\x01\xff")


def _gen_time(text: str) -> str:
    """GeneralizedTime '20261211103000Z' / '20261211103000.123Z' -> ISO 8601 UTC."""
    base = datetime.strptime(text[:14], "%Y%m%d%H%M%S")
    frac = text[14:-1] if text.endswith("Z") else ""
    return base.strftime("%Y-%m-%dT%H:%M:%S") + (frac if frac.startswith(".") else "") + "Z"


def read_timestamp(tsr: bytes) -> dict:
    """
    Read a TimeStampResp (or a bare TimeStampToken) without trusting it yet.
    Returns status, the stamped hash, time, serial, nonce and the pieces needed to check the signature.
    """
    top = _read(tsr)
    kids = _kids(tsr, top)
    if kids and kids[0][0] == 0x30 and _kids(tsr, kids[0]) and _kids(tsr, kids[0])[0][0] == 0x02:
        status = _int_value(tsr, _kids(tsr, kids[0])[0])        # TimeStampResp: status first
        if status not in (0, 1) or len(kids) < 2:
            return {"granted": False, "status": status}
        token = kids[1]
    else:
        status, token = 0, top                                    # already a TimeStampToken
    content_type, wrapper = _kids(tsr, token)[:2]
    if _oid_text(tsr, content_type) != OID_SIGNED_DATA:
        raise ValueError("time-stamp token is not CMS SignedData")
    signed = _kids(tsr, _kids(tsr, wrapper)[0])
    encap = _kids(tsr, signed[2])
    if _oid_text(tsr, encap[0]) != OID_TST_INFO:
        raise ValueError("time-stamp token does not carry TSTInfo")
    octet = _kids(tsr, encap[1])[0]
    tst = tsr[octet[1]:octet[2]]
    info = _kids(tst, _read(tst))
    imprint = _kids(tst, info[2])
    result = {"granted": True, "status": status, "tst_info": tst,
              "policy": _oid_text(tst, info[1]),
              "hash_algorithm": HASHES.get(_oid_text(tst, _kids(tst, imprint[0])[0]), "unknown"),
              "hashed_message": tst[imprint[1][1]:imprint[1][2]],
              "serial": format(_int_value(tst, info[3]), "x"),
              "gen_time": _gen_time(tst[info[4][1]:info[4][2]].decode("ascii")), "nonce": None,
              "certificates": [tsr[c[3]:c[2]] for el in signed[3:-1] if el[0] == 0xA0 for c in _kids(tsr, el)]}
    for el in info[5:]:
        if el[0] == 0x02:
            result["nonce"] = _int_value(tst, el)
    signer = _kids(tsr, _kids(tsr, signed[-1])[0])
    i = 3
    result["digest_algorithm"] = HASHES.get(_oid_text(tsr, _kids(tsr, signer[2])[0]), "unknown")
    if signer[i][0] == 0xA0:                                      # signed attributes
        attrs = signer[i]
        result["signed_attrs"] = b"\x31" + tsr[attrs[3] + 1:attrs[2]]   # signed as a SET, not [0]
        for attr in _kids(tsr, attrs):
            oid, values = _kids(tsr, attr)
            if _oid_text(tsr, oid) == OID_MESSAGE_DIGEST:
                v = _kids(tsr, values)[0]
                result["message_digest"] = tsr[v[1]:v[2]]
        i += 1
    result["signature_algorithm"] = _oid_text(tsr, _kids(tsr, signer[i])[0])
    result["signature"] = tsr[signer[i + 1][1]:signer[i + 1][2]]
    return result


def _check_tsa_signature(r: dict) -> tuple:
    """(True/False/None, who signed, note). None = could not be checked (no cryptography / no cert)."""
    if not crypto_available():
        return None, None, "install 'cryptography' to check the TSA's signature"
    if "signed_attrs" not in r or "message_digest" not in r:
        return False, None, "token has no signed attributes"
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    algo = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384,
            "sha512": hashes.SHA512}.get(r["digest_algorithm"])
    if algo is None:
        return False, None, "unknown digest algorithm"
    if hashlib.new(r["digest_algorithm"], r["tst_info"]).digest() != r["message_digest"]:
        return False, None, "the signed digest does not match the time-stamp content"
    if not r["certificates"]:
        return None, None, "the TSA sent no certificate (check with its published certificate)"
    for der in r["certificates"]:
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        try:
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(r["signature"], r["signed_attrs"], padding.PKCS1v15(), algo())
            elif isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(r["signature"], r["signed_attrs"], ec.ECDSA(algo()))
            elif isinstance(key, ed25519.Ed25519PublicKey):
                key.verify(r["signature"], r["signed_attrs"])
            else:
                continue
        except InvalidSignature:
            continue
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            for_stamping = any(u.dotted_string == OID_TIME_STAMPING for u in eku)
        except x509.ExtensionNotFound:
            for_stamping = False
        note = "" if for_stamping else "signing certificate is not marked for time stamping"
        return for_stamping, cert.subject.rfc4514_string(), note
    return False, None, "no certificate in the token verifies its signature"


def verify_timestamp(tsr: bytes, data: bytes, nonce: int = None) -> dict:
    """Does this time stamp cover exactly `data`? Returns a dict with ok, gen_time, tsa and notes."""
    try:
        r = read_timestamp(tsr)
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        return {"ok": False, "gen_time": None, "tsa": None, "note": f"not a readable time stamp: {exc}"}
    if not r["granted"]:
        return {"ok": False, "gen_time": None, "tsa": None, "note": f"the TSA refused (status {r['status']})"}
    if r["hash_algorithm"] not in HASHES.values():
        return {"ok": False, "gen_time": r["gen_time"], "tsa": None, "note": "unknown hash algorithm"}
    if hashlib.new(r["hash_algorithm"], data).digest() != r["hashed_message"]:
        return {"ok": False, "gen_time": r["gen_time"], "tsa": None,
                "note": "the time stamp is for different data (the seal was changed)"}
    if nonce is not None and r["nonce"] != nonce:
        return {"ok": False, "gen_time": r["gen_time"], "tsa": None, "note": "nonce does not match the request"}
    signed, tsa, note = _check_tsa_signature(r)
    return {"ok": signed is not False, "signature_checked": signed is True, "gen_time": r["gen_time"],
            "tsa": tsa, "serial": r["serial"], "policy": r["policy"],
            "note": note or "TSA signature valid; trust in the TSA's certificate chain is not checked here "
                            "(openssl ts -verify -CAfile <TSA root> does that)"}


def tsa_url(url: str = None) -> str:
    """The time-stamping authority to use: the one given, else ARIXA_TSA_URL, else config.TSA_URL."""
    return url or os.environ.get("ARIXA_TSA_URL") or config.TSA_URL


def request_timestamp(data: bytes, url: str = None, timeout: int = 20) -> tuple:
    """
    Ask a TSA to time-stamp SHA-256(data). Only that hash and a random nonce are sent.
    Returns (response bytes, verify_timestamp() result). Raises OSError/ValueError on failure.
    """
    url = tsa_url(url)
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("the TSA address must start with http:// or https://")
    nonce = secrets.randbits(63)
    req = urllib.request.Request(url, data=timestamp_request(hashlib.sha256(data).digest(), nonce),
                                 headers={"Content-Type": "application/timestamp-query"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:      # noqa: S310 (http(s) only, checked above)
        tsr = resp.read(1_000_000)
    check = verify_timestamp(tsr, data, nonce)
    if not check["ok"]:
        raise ValueError(f"time stamp from {url} rejected: {check['note']}")
    return tsr, {**check, "url": url}


# ---------------------------------------------------------------------------
# Seal a case / check a sealed case
# ---------------------------------------------------------------------------
def build_seal(file_hashes: dict, manifest: list, custody_head, case: dict, tsa_url: str = None,
               timestamp: bool = False) -> dict:
    """
    The seal files for a case: {name: bytes} plus what happened ('signed_by', 'timestamp', 'warnings').
    file_hashes: {path inside the ZIP: sha256} of every other file in the ZIP.
    """
    key, warnings = None, []
    try:
        key = signing_key()
    except (ValueError, OSError) as exc:
        warnings.append(f"case not signed: {exc}")
    if key is None and not warnings:
        warnings.append("case not signed: install the 'cryptography' package")
    seal = {"format": FORMAT, "created_utc": evidence.now_utc_iso(), "tool": "ARIXA Forensic Timeline",
            "case": case, "custody_head": custody_head,
            "evidence": [{k: e.get(k) for k in ("evidence_file", "sha256", "size_bytes", "source_label")}
                         for e in manifest],
            "files": dict(sorted(file_hashes.items())),
            "public_key": None, "note": "Integrity and provenance of this export; not a forensic certification."}
    if key is not None:
        raw = _raw_public(key.public_key())
        seal["public_key"] = {"algorithm": "Ed25519", "raw_hex": raw.hex(), "fingerprint": fingerprint(raw)}
    seal_bytes = json.dumps(seal, indent=2).encode("utf-8")
    out = {SEAL_FILE: seal_bytes}
    if key is not None:
        out[SIG_FILE] = base64.b64encode(key.sign(seal_bytes)) + b"\n"
    stamp = None
    if timestamp:
        try:
            tsr, stamp = request_timestamp(seal_bytes, tsa_url)
            out[TSR_FILE] = tsr
        except (OSError, ValueError) as exc:
            warnings.append(f"no time stamp: {exc}")
    return {"files": out, "seal_sha256": hashlib.sha256(seal_bytes).hexdigest(),
            "signed_by": seal["public_key"]["fingerprint"] if seal["public_key"] else None,
            "timestamp": stamp, "warnings": warnings}


def _check(name: str, ok, detail: str) -> dict:
    return {"name": name, "ok": ok, "detail": detail}


def verify_bundle(data: bytes, trusted_fingerprint: str = None) -> dict:
    """
    Check a case ZIP completely offline: files vs seal, evidence vs manifest, custody chain vs
    seal, signature, and the time stamp if there is one. ok is False if any check fails.
    """
    checks = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return {"ok": False, "checks": [_check("Readable ZIP", False, "not a ZIP file")], "seal": None}
    names = set(z.namelist())
    if SEAL_FILE not in names:
        return {"ok": False, "seal": None,
                "checks": [_check("Seal present", False, "no case_seal.json: this ZIP was not sealed")]}
    seal_bytes = z.read(SEAL_FILE)
    try:
        seal = json.loads(seal_bytes)
        assert seal.get("format") == FORMAT
    except (ValueError, AssertionError):
        return {"ok": False, "seal": None, "checks": [_check("Seal present", False, "case_seal.json is unreadable")]}
    checks.append(_check("Seal present", True, f"sealed {seal['created_utc']}"))

    listed = seal.get("files", {})
    changed = [n for n, h in listed.items() if n not in names or hashlib.sha256(z.read(n)).hexdigest() != h]
    extra = sorted(names - set(listed) - set(SEAL_FILES) - {n for n in names if n.endswith("/")})
    checks.append(_check("Every file matches the seal", not changed and not extra,
                         f"{len(listed)} files match" if not changed and not extra else
                         "; ".join(([f"changed or missing: {', '.join(changed[:5])}"] if changed else [])
                                   + ([f"not in the seal: {', '.join(extra[:5])}"] if extra else []))))

    bad = [e["evidence_file"] for e in seal.get("evidence", [])
           if f"evidence/{e['evidence_file']}" not in names
           or hashlib.sha256(z.read(f"evidence/{e['evidence_file']}")).hexdigest() != e["sha256"]]
    checks.append(_check("Evidence copies match their SHA-256", not bad,
                         f"{len(seal.get('evidence', []))} copies OK" if not bad else f"mismatch: {', '.join(bad[:5])}"))

    if "chain_of_custody.log" in names:
        lines = z.read("chain_of_custody.log").decode("utf-8").splitlines()
        chain = evidence.verify_custody(lines)
        same_head = chain.get("head") == seal.get("custody_head")
        checks.append(_check("Chain of custody intact", chain["status"] == "OK" and same_head,
                             f"{chain['sealed']} sealed entries, head {str(chain.get('head'))[:16]}..." if chain["status"] == "OK"
                             and same_head else (f"broken at line {chain['line']}: {chain['reason']}"
                                                 if chain["status"] != "OK" else "head differs from the seal")))

    key = seal.get("public_key")
    if not key:
        checks.append(_check("Signature", None, "not signed"))
    elif SIG_FILE not in names:
        checks.append(_check("Signature", False, "signature file missing"))
    elif not crypto_available():
        checks.append(_check("Signature", None, "install 'cryptography' to check it"))
    else:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["raw_hex"])).verify(
                base64.b64decode(z.read(SIG_FILE)), seal_bytes)
            fp = fingerprint(bytes.fromhex(key["raw_hex"]))
            trusted = trusted_fingerprint is None or \
                trusted_fingerprint.replace(" ", "").lower() == fp.replace(" ", "")
            checks.append(_check("Signature", trusted,
                                 f"valid, key {fp}" + ("" if trusted_fingerprint is None else
                                                       " (the key you trust)" if trusted else
                                                       " - NOT the key you trust")))
        except (InvalidSignature, ValueError):
            checks.append(_check("Signature", False, "signature does not match case_seal.json"))

    stamp = None
    if TSR_FILE in names:
        stamp = verify_timestamp(z.read(TSR_FILE), seal_bytes)
        checks.append(_check("Trusted time stamp (RFC 3161)", stamp["ok"],
                             f"{stamp['gen_time']} by {stamp.get('tsa') or 'unknown TSA'}. {stamp['note']}"
                             if stamp["ok"] else stamp["note"]))
    else:
        checks.append(_check("Trusted time stamp (RFC 3161)", None, "not time-stamped"))
    return {"ok": all(c["ok"] is not False for c in checks), "checks": checks, "seal": seal, "timestamp": stamp}
