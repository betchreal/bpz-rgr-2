import http.client
import requests

HOST = "127.0.0.1"
PORT = 8080
FORGED_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
              "eyJ1c2VyIjoiZm9yZ2VkIiwiaXNzIjoiYXR0YWNrZXIifQ."
              "qyl_LsScdLuoui9YdfNDACjf3DhVDL_VPD5Tk_2uWA4")
SQLI = "' UNION SELECT username, password, id FROM user -- "


def raw_get(path):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, body


def test_sqli_search(base, token):
    headers = {"Authorization": token}
    injected = requests.post(base + "/search", headers=headers,
                             json={"search": SQLI}, timeout=5)
    assert "admin123" not in injected.text
    normal = requests.post(base + "/search", headers=headers,
                           json={"search": "nouser"}, timeout=5)
    assert normal.status_code == 200


def test_ssti_404():
    _, body = raw_get("/{{1337*1337}}")
    assert "1787569" not in body
    status, _ = raw_get("/no-such-page")
    assert status == 404


def test_reflected_xss_404():
    _, body = raw_get("/<script>alert(1)</script>")
    assert "<script>alert(1)</script>" not in body
    status, _ = raw_get("/no-such-page")
    assert status == 404


def test_yaml_deserialization(base):
    payload = '!!python/object/apply:subprocess.check_output [["id"]]'
    attack = requests.post(base + "/yaml_hammer",
                           files={"file": ("rce.yml", payload)}, timeout=10)
    assert "uid=0(root)" not in attack.text
    normal = requests.post(base + "/yaml_hammer",
                           files={"file": ("ok.yml", "greeting: hello")}, timeout=10)
    assert "hello" in normal.text


def test_jwt_signature(base, token):
    forged = requests.get(base + "/get/1",
                          headers={"Authorization": FORGED_JWT}, timeout=5)
    assert forged.status_code != 200
    assert "cc_num" not in forged.text
    valid = requests.get(base + "/get/1",
                         headers={"Authorization": token}, timeout=5)
    assert valid.status_code == 200
