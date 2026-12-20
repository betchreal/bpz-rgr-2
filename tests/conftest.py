import pytest
import requests

BASE = "http://127.0.0.1:8080"


@pytest.fixture(scope="session")
def base():
    try:
        requests.get(BASE, timeout=5)
    except requests.RequestException:
        pytest.exit("Стенд недоступний на " + BASE + "; підніміть його: docker compose up -d")
    return BASE


@pytest.fixture(scope="session")
def token(base):
    resp = requests.post(base + "/login",
                         json={"username": "admin", "password": "admin123"}, timeout=5)
    tok = resp.headers.get("Authorization")
    if not tok:
        pytest.exit("Не вдалося отримати токен адміністратора")
    return tok
