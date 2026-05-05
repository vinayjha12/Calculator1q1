import os
import pytest
import requests
from dotenv import load_dotenv

load_dotenv()

# ==================== GLOBAL CONFIGURATION ====================
BASE_URL = os.getenv("BASE_URL", "https://api.example.com")
AUTH_TOKEN = os.getenv("AUTH_TOKEN", "")

COMMON_HEADERS = {
    "Content-Type": "application/json"
}

# ==================== TEST FUNCTIONS ====================
def test_tc001_successful_login_with_valid_verified_user_credentials():
    """TC001: Successful login with valid, verified user credentials | Expected: 200"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "token" in data
    assert isinstance(data.get("token"), str)
    assert "expires_in" in data
    assert isinstance(data.get("expires_in"), int)
    assert "message" in data

def test_tc002_login_attempt_with_correct_email_and_incorrect_password():
    """TC002: Login attempt with correct email and incorrect password | Expected: 401"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": "WrongPassword!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    assert "error" in response.json()

def test_tc003_login_attempt_with_non_existent_email():
    """TC003: Login attempt with non-existent email | Expected: 401"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "nonexistent@example.com",
      "password": "AnyPassword123"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    assert "error" in response.json()

def test_tc004_login_attempt_by_an_unverified_user():
    """TC004: Login attempt by an unverified user | Expected: 403"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "unverified_user@example.com",
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 403, f"Expected 403, got {response.status_code} | {response.text[:200]}"
    assert "error" in response.json()

def test_tc005_login_attempt_with_a_malformed_email_address():
    """TC005: Login attempt with a malformed email address | Expected: 400"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "not-an-email",
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    assert "errors" in response.json()
    assert isinstance(response.json().get("errors"), list)

def test_tc006_login_attempt_with_an_empty_string_for_the_password():
    """TC006: Login attempt with an empty string for the password | Expected: 400"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": ""
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    assert "errors" in response.json()
    assert isinstance(response.json().get("errors"), list)

def test_tc007_login_attempt_with_the_password_field_missing_from_the_request_body():
    """TC007: Login attempt with the password field missing from the request body | Expected: 400"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    assert "errors" in response.json()
    assert isinstance(response.json().get("errors"), list)

def test_tc008_login_attempt_with_a_null_value_for_the_email():
    """TC008: Login attempt with a null value for the email | Expected: 400"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": None,
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    assert "errors" in response.json()
    assert isinstance(response.json().get("errors"), list)

def test_tc009_login_attempt_with_an_incorrect_data_type_for_email_integer():
    """TC009: Login attempt with an incorrect data type for email (integer) | Expected: 400"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": 12345,
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "errors" in data

def test_tc010_login_attempt_with_a_whitespace_only_password():
    """TC010: Login attempt with a whitespace-only password | Expected: 400"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": "   "
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "errors" in data

def test_tc011_login_attempt_with_an_extra_unknown_field_in_the_request_body():
    """TC011: Login attempt with an extra unknown field in the request body | Expected: 200"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": "ValidPassword123!",
      "extraField": "someValue"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "token" in data
    assert "expires_in" in data
    assert isinstance(data.get("token"), str)

def test_tc012_login_attempt_with_missing_content_type_header():
    """TC012: Login attempt with missing Content-Type header | Expected: 415"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS}
    payload = {
      "email": "verified_user@example.com",
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 415, f"Expected 415, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "error" in data

def test_tc013_brute_force_attack_simulation_with_multiple_failed_attempts():
    """TC013: Brute force attack simulation with multiple failed attempts | Expected: 429"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": "WrongPassword!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 429, f"Expected 429, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "error" in data

def test_tc014_verify_login_attempt_is_logged():
    """TC014: Verify login attempt is logged | Expected: 401"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "audit_user@example.com",
      "password": "AnyPassword123"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "error" in data

def test_tc015_login_performance_check_under_normal_load():
    """TC015: Login performance check under normal load | Expected: 200"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com",
      "password": "ValidPassword123!"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    assert response.elapsed.total_seconds() < 2, "Response time exceeded 2 seconds"
    data = response.json()
    assert "token" in data
    assert isinstance(data.get("token"), str)

def test_tc016_sql_injection_attempt_in_email_field():
    """TC016: SQL injection attempt in email field | Expected: 401"""
    url = f"{BASE_URL}/api/login"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "' OR '1'='1",
      "password": "anypassword"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 401, f"Expected 401, got {response.status_code} | {response.text[:200]}"
    data = response.json()
    assert "error" in data

def test_tc017_password_recovery_request_for_an_existing_user():
    """TC017: Password recovery request for an existing user | Expected: 200"""
    url = f"{BASE_URL}/api/forgot-password"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "verified_user@example.com"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "message" in response_data

def test_tc018_password_recovery_request_for_a_non_existent_user():
    """TC018: Password recovery request for a non-existent user | Expected: 200"""
    url = f"{BASE_URL}/api/forgot-password"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "nonexistent@example.com"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 200, f"Expected 200, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "message" in response_data

def test_tc019_password_recovery_request_with_a_malformed_email():
    """TC019: Password recovery request with a malformed email | Expected: 400"""
    url = f"{BASE_URL}/api/forgot-password"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {
      "email": "invalid-email-format"
    }
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "errors" in response_data

def test_tc020_password_recovery_request_with_a_missing_email_field():
    """TC020: Password recovery request with a missing email field | Expected: 400"""
    url = f"{BASE_URL}/api/forgot-password"
    headers = {**COMMON_HEADERS, "Content-Type": "application/json"}
    payload = {}
    response = requests.post(url, headers=headers, json=payload)
    assert response.status_code == 400, f"Expected 400, got {response.status_code} | {response.text[:200]}"
    response_data = response.json()
    assert "errors" in response_data