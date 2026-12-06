import os
os.environ["DATABASE_URL"] = "sqlite:///./test_scamshield.db"

import pytest
from fastapi.testclient import TestClient
from app.core.database import Base, engine
from app.main import app
from app.services.ssrf_guard import validate_url_safety

client = TestClient(app)


@pytest.fixture(autouse=True, scope="module")
def setup_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("./test_scamshield.db"):
        os.remove("./test_scamshield.db")


def test_health():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_demo_login():
    res = client.post("/api/auth/demo")
    assert res.status_code == 200
    data = res.json()
    assert data["email"] == "demo@scamshield.example"
    assert data["access_token"]
    client.post("/api/auth/logout")


def test_auth_register_login_and_isolation():
    r1 = client.post("/api/auth/register", json={"email": "u1@test.com", "full_name": "User One", "password": "StrongPassword123!"})
    assert r1.status_code == 201

    scan_res = client.post("/api/scans/analyze", json={"content": "URGENT: Share your OTP immediately!", "scan_type": "phishing"})
    assert scan_res.status_code == 200
    scan_id = scan_res.json()["scan_id"]

    # Register second user and verify they cannot access User One's scan
    client.post("/api/auth/logout")
    r2 = client.post("/api/auth/register", json={"email": "u2@test.com", "full_name": "User Two", "password": "StrongPassword123!"})
    assert r2.status_code == 201
    forbidden = client.get(f"/api/scans/{scan_id}")
    assert forbidden.status_code == 404


def test_ssrf_guard():
    assert validate_url_safety("http://127.0.0.1/admin")[0] is False
    assert validate_url_safety("http://localhost:8000")[0] is False
    assert validate_url_safety("http://169.254.169.254/latest/meta-data")[0] is False
    assert validate_url_safety("file:///etc/passwd")[0] is False
    assert validate_url_safety("https://example.com")[0] is True


def test_file_upload_mime_spoofing_blocked():
    client.post("/api/auth/login", json={"email": "u1@test.com", "password": "StrongPassword123!"})
    res = client.post(
        "/api/scans/upload",
        files={"file": ("fake.pdf", b"NOT_A_REAL_PDF_HEADER", "application/pdf")},
        data={"scan_type": "recruitment"},
    )
    assert res.status_code == 400


def test_synthetic_corpus_evaluation():
    client.post("/api/auth/login", json={"email": "u1@test.com", "password": "StrongPassword123!"})
    corpus = [
        ("Congratulations! Pay Rs 2500 registration fee to hr.acme@gmail.com for direct joining.", "recruitment", True),
        ("We are pleased to invite you for a technical interview at careers@acme-corp.com.", "recruitment", False),
        ("URGENT: Your bank account is suspended. Share your OTP and CVV immediately.", "phishing", True),
        ("Hi team, please find the Q3 project roadmap attached for tomorrow's sync.", "phishing", False),
        ("http://paypal-secure-verify.xyz/auth", "url", True),
        ("https://github.com/fastapi/fastapi", "url", False),
        ("Congratulations! You won Rs 50000! Scan QR code and enter UPI PIN to receive.", "fake_offer", True),
        ("Get 15% off on your next order with code WELCOME15 at checkout.", "fake_offer", False),
    ]
    tp = fp = tn = fn = 0
    for text, stype, is_malicious in corpus:
        r = client.post("/api/scans/analyze", json={"content": text, "scan_type": stype})
        assert r.status_code == 200
        score = r.json()["risk_score"]
        predicted_malicious = score >= 40
        if is_malicious and predicted_malicious:
            tp += 1
        elif not is_malicious and predicted_malicious:
            fp += 1
        elif not is_malicious and not predicted_malicious:
            tn += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    assert precision >= 0.9
    assert recall >= 0.9
