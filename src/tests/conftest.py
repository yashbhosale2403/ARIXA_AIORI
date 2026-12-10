"""Shared test settings: never touch the real signing key, never reach a real time-stamping server."""
import os

import pytest


@pytest.fixture(scope="session", autouse=True)
def _isolated_seal(tmp_path_factory):
    saved = {k: os.environ.get(k) for k in ("ARIXA_SIGNING_KEY", "ARIXA_TSA_URL")}
    os.environ["ARIXA_SIGNING_KEY"] = str(tmp_path_factory.mktemp("keys") / "test_signing_ed25519.pem")
    os.environ["ARIXA_TSA_URL"] = "http://127.0.0.1:9/"        # closed port: a stray request fails fast
    yield
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
