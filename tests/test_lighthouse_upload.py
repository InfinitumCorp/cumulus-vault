"""The Lighthouse upload must stream the archive, not build the request body in memory."""
import email
import hashlib
import threading
import tracemalloc
from email import policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cumulus_vault.storage import LighthouseBackend

_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"


@pytest.fixture
def server(monkeypatch):
    """Loopback stand-in for the upload API. Keeps the bodies only when ``keep`` is set."""
    state = {"requests": [], "keep": True, "redirects": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            left = int(self.headers["Content-Length"])
            body, received = bytearray(), 0
            while left:
                chunk = self.rfile.read(min(left, 1 << 16))
                if not chunk:
                    break
                left -= len(chunk)
                received += len(chunk)
                if state["keep"]:
                    body += chunk
            state["requests"].append({"headers": dict(self.headers), "body": bytes(body), "received": received})
            if state["redirects"]:
                state["redirects"] -= 1
                self.send_response(307)
                self.send_header("Location", self.path)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            reply = b'{"Hash": "%s"}' % _CID.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("LIGHTHOUSE_API_KEY", "test-not-a-real-key")
    monkeypatch.setattr(LighthouseBackend, "UPLOAD", f"http://127.0.0.1:{httpd.server_address[1]}/api/v0/add")
    yield state
    httpd.shutdown()
    httpd.server_close()


def _file_part(request):
    raw = b"Content-Type: " + request["headers"]["Content-Type"].encode() + b"\r\n\r\n" + request["body"]
    parts = list(email.message_from_bytes(raw, policy=policy.HTTP).iter_parts())
    assert len(parts) == 1
    return parts[0]


@pytest.mark.parametrize("size", [0, 1, 200_000])
def test_upload_is_a_well_formed_multipart_file(tmp_path, server, size):
    data = (bytes(range(256)) * (size // 256 + 1))[:size]
    src = tmp_path / "payload.cvault"
    src.write_bytes(data)
    assert LighthouseBackend().put(src) == _CID
    [request] = server["requests"]
    part = _file_part(request)
    assert part.get_param("name", header="content-disposition") == "file"
    assert part.get_filename() == "payload.cvault"
    assert part.get_payload(decode=True) == data


def test_upload_is_resent_whole_after_a_redirect(tmp_path, server):
    server["redirects"] = 1
    src = tmp_path / "payload.cvault"
    src.write_bytes(b"0123456789" * 1000)
    assert LighthouseBackend().put(src) == _CID
    first, second = server["requests"]
    assert hashlib.sha256(second["body"]).digest() == hashlib.sha256(first["body"]).digest()
    assert _file_part(second).get_payload(decode=True) == src.read_bytes()


def test_upload_memory_does_not_grow_with_the_file(tmp_path, server):
    server["keep"] = False
    src = tmp_path / "payload.cvault"
    size = 32 * 1024 * 1024
    with open(src, "wb") as f:
        f.truncate(size)  # sparse: takes no real disk space
    backend = LighthouseBackend()
    tracemalloc.start()
    try:
        backend.put(src)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert server["requests"][0]["received"] > size
    assert peak < 8 * 1024 * 1024
