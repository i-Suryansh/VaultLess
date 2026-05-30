from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (
    AuthenticationCredential,
    AuthenticatorAssertionResponse,
    AuthenticatorAttestationResponse,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    RegistrationCredential,
    UserVerificationRequirement,
)

from core import generateAccountKey, getPassword
from keyfetcher import retrieveAccountEntry, storeAccountEntry

app = Flask(__name__)
app.secret_key = "change-me-in-production"

rpName = "VaultLess"
credentialFile = Path("webauthn_credentials.json")


def _isIpHost() -> bool:
    return request.host.split(":")[0] in {"127.0.0.1", "0.0.0.0"}


homeTemplate = """
<!doctype html>
<html lang=\"en\">
  <head>
    <meta charset=\"utf-8\" />
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
    <title>VaultLess</title>
    <style>
      :root {
        --bg: #f4f1ec;
        --ink: #1e1b18;
        --accent: #1f6f8b;
        --accent-dark: #145264;
        --card: #ffffff;
      }
      * { box-sizing: border-box; }
      body {
        margin: 0;
        font-family: "Gill Sans", "Trebuchet MS", sans-serif;
        background: radial-gradient(circle at top, #fdfaf5, #efe7db);
        color: var(--ink);
      }
      .wrap {
        max-width: 820px;
        margin: 0 auto;
        padding: 48px 24px 72px;
      }
      header {
        display: flex;
        align-items: center;
        justify-content: space-between;
      }
      h1 {
        margin: 0;
        font-size: 2.4rem;
        letter-spacing: 0.02em;
      }
      .card {
        background: var(--card);
        padding: 24px;
        border-radius: 16px;
        box-shadow: 0 12px 30px rgba(0, 0, 0, 0.08);
        margin-top: 24px;
      }
      label {
        display: block;
        margin-top: 12px;
        font-weight: 600;
      }
      input {
        width: 100%;
        padding: 10px 12px;
        margin-top: 6px;
        border-radius: 10px;
        border: 1px solid #d4c8ba;
        font-size: 1rem;
      }
      button {
        margin-top: 16px;
        padding: 12px 18px;
        border: none;
        border-radius: 10px;
        background: var(--accent);
        color: white;
        font-weight: 700;
        cursor: pointer;
      }
      button:hover { background: var(--accent-dark); }
      .grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); }
      .output { margin-top: 12px; font-family: "Courier New", monospace; }
      .note { margin-top: 20px; font-size: 0.9rem; color: #4a433d; }
    </style>
  </head>
  <body>
    <div class=\"wrap\">
      <header>
        <h1>VaultLess</h1>
        <form method=\"post\" action=\"/logout\">
          <button type=\"submit\">Log Out</button>
        </form>
      </header>

      <div class=\"grid\">
        <div class=\"card\">
          <h2>Set New Password</h2>
          <label>Account Name</label>
          <input id=\"setAccount\" />
          <label>User Name</label>
          <input id=\"setUser\" />
          <label>Keyword</label>
          <input id=\"setKeyword\" type=\"password\" />
          <label>Password Length</label>
          <input id=\"setLength\" type=\"number\" min=\"1\" value=\"16\" />
          <label>Uppercase Count</label>
          <input id=\"setUppercase\" type=\"number\" min=\"0\" value=\"0\" />
          <label>Special Count</label>
          <input id=\"setSpecial\" type=\"number\" min=\"0\" value=\"0\" />
          <button onclick=\"setPassword()\">Generate + Store</button>
          <div class=\"output\" id=\"setOutput\"></div>
        </div>

        <div class=\"card\">
          <h2>Retrieve Password</h2>
          <label>Account Name</label>
          <input id=\"getAccount\" />
          <label>User Name</label>
          <input id=\"getUser\" />
          <label>Keyword</label>
          <input id=\"getKeyword\" type=\"password\" />
          <button onclick=\"getPassword()\">Reveal Password</button>
          <div class=\"output\" id=\"getOutput\"></div>
        </div>
      </div>

      <p class=\"note\">Touch ID login is enforced for all actions in this vault.</p>
    </div>

    <script>
      async function setPassword() {
        const payload = {
          accountName: document.getElementById("setAccount").value.trim(),
          userName: document.getElementById("setUser").value.trim(),
          keyword: document.getElementById("setKeyword").value.trim(),
          passwordLength: parseInt(document.getElementById("setLength").value, 10),
          uppercaseCount: parseInt(document.getElementById("setUppercase").value, 10),
          specialCount: parseInt(document.getElementById("setSpecial").value, 10),
        };
        const response = await fetch("/api/set-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await response.json();
        document.getElementById("setOutput").textContent = data.message;
      }

      async function getPassword() {
        const payload = {
          accountName: document.getElementById("getAccount").value.trim(),
          userName: document.getElementById("getUser").value.trim(),
          keyword: document.getElementById("getKeyword").value.trim(),
        };
        const response = await fetch("/api/get-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await response.json();
        document.getElementById("getOutput").textContent = data.message;
      }
    </script>
  </body>
</html>
"""


loginTemplate = """
<!doctype html>
<html lang=\"en\">
  <head>
    <meta charset=\"utf-8\" />
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
    <title>VaultLess Login</title>
    <style>
      body {
        margin: 0;
        font-family: "Gill Sans", "Trebuchet MS", sans-serif;
        background: radial-gradient(circle at top, #fdfaf5, #efe7db);
        color: #1e1b18;
      }
      .wrap {
        max-width: 640px;
        margin: 0 auto;
        padding: 64px 24px;
      }
      .card {
        background: #ffffff;
        padding: 28px;
        border-radius: 16px;
        box-shadow: 0 12px 30px rgba(0, 0, 0, 0.08);
      }
      button {
        margin-top: 16px;
        padding: 12px 18px;
        border: none;
        border-radius: 10px;
        background: #1f6f8b;
        color: white;
        font-weight: 700;
        cursor: pointer;
      }
      button:hover { background: #145264; }
      .status { margin-top: 12px; font-family: "Courier New", monospace; }
    </style>
  </head>
  <body>
    <div class=\"wrap\">
      <div class=\"card\">
        <h1>Unlock With Touch ID</h1>
        <p>Register a passkey once, then use Touch ID to unlock the vault.</p>
        <p id=\"hostWarning\" class=\"status\"></p>
        <button onclick=\"registerPasskey()\">Register Touch ID</button>
        <button onclick=\"loginPasskey()\">Sign In With Touch ID</button>
        <div class=\"status\" id=\"status\"></div>
      </div>
    </div>

    <script>
      const statusEl = () => document.getElementById("status");

      function setStatus(message) {
        statusEl().textContent = message;
      }

      const hostWarning = document.getElementById("hostWarning");
      if (location.hostname === "127.0.0.1" || location.hostname === "0.0.0.0") {
        hostWarning.textContent = "WebAuthn requires a domain. Please use http://localhost:5001/login.";
      }

      if (!window.isSecureContext) {
        setStatus("WebAuthn requires a secure context. Use https:// or http://localhost:5001.");
      } else if (!window.PublicKeyCredential) {
        setStatus("WebAuthn is not supported in this browser.");
      }

      function bufferToBase64url(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = "";
        bytes.forEach((b) => (binary += String.fromCharCode(b)));
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      }

      function base64urlToBuffer(base64url) {
        const padding = "=".repeat((4 - (base64url.length % 4)) % 4);
        const base64 = (base64url + padding).replace(/-/g, "+").replace(/_/g, "/");
        const raw = atob(base64);
        const buffer = new ArrayBuffer(raw.length);
        const bytes = new Uint8Array(buffer);
        for (let i = 0; i < raw.length; i++) {
          bytes[i] = raw.charCodeAt(i);
        }
        return buffer;
      }

      async function registerPasskey() {
        try {
          const optionsResponse = await fetch("/webauthn/register/options", { method: "POST" });
          const options = await optionsResponse.json();
          options.challenge = base64urlToBuffer(options.challenge);
          options.user.id = base64urlToBuffer(options.user.id);
          if (options.excludeCredentials) {
            options.excludeCredentials = options.excludeCredentials.map((cred) => ({
              ...cred,
              id: base64urlToBuffer(cred.id),
            }));
          }

          const credential = await navigator.credentials.create({ publicKey: options });
          const credentialJson = {
            id: credential.id,
            rawId: bufferToBase64url(credential.rawId),
            type: credential.type,
            response: {
              clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
              attestationObject: bufferToBase64url(credential.response.attestationObject),
            },
          };

          const verifyResponse = await fetch("/webauthn/register/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(credentialJson),
          });
          const result = await verifyResponse.json();
          setStatus(result.message);
          if (result.ok) {
            window.location.href = "/";
          }
        } catch (error) {
          setStatus(error?.message || "Registration failed.");
        }
      }

      async function loginPasskey() {
        try {
          const optionsResponse = await fetch("/webauthn/auth/options", { method: "POST" });
          const options = await optionsResponse.json();
          options.challenge = base64urlToBuffer(options.challenge);
          if (options.allowCredentials) {
            options.allowCredentials = options.allowCredentials.map((cred) => ({
              ...cred,
              id: base64urlToBuffer(cred.id),
            }));
          }

          const assertion = await navigator.credentials.get({ publicKey: options });
          const assertionJson = {
            id: assertion.id,
            rawId: bufferToBase64url(assertion.rawId),
            type: assertion.type,
            response: {
              clientDataJSON: bufferToBase64url(assertion.response.clientDataJSON),
              authenticatorData: bufferToBase64url(assertion.response.authenticatorData),
              signature: bufferToBase64url(assertion.response.signature),
              userHandle: assertion.response.userHandle
                ? bufferToBase64url(assertion.response.userHandle)
                : null,
            },
          };

          const verifyResponse = await fetch("/webauthn/auth/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(assertionJson),
          });
          const result = await verifyResponse.json();
          setStatus(result.message);
          if (result.ok) {
            window.location.href = "/";
          }
        } catch (error) {
          setStatus(error?.message || "Authentication failed.");
        }
      }
    </script>
  </body>
</html>
"""


@app.get("/")
def home() -> Any:
    if not session.get("authenticated"):
        return redirect(url_for("login"))
    return render_template_string(homeTemplate)


@app.get("/login")
def login() -> Any:
    if session.get("authenticated"):
        return redirect(url_for("home"))
    return render_template_string(loginTemplate)


@app.post("/logout")
def logout() -> Any:
    session.clear()
    return redirect(url_for("login"))


@app.post("/api/set-password")
def setPasswordApi() -> Any:
    if not session.get("authenticated"):
        return jsonify({"message": "Not authenticated."}), 401

    payload = request.get_json(silent=True) or {}
    accountName = str(payload.get("accountName", "")).strip()
    userName = str(payload.get("userName", "")).strip()
    keyword = str(payload.get("keyword", "")).strip()
    passwordLength = payload.get("passwordLength")
    uppercaseCount = payload.get("uppercaseCount")
    specialCount = payload.get("specialCount")

    if not accountName or not userName or not keyword:
        return jsonify({"message": "Account name, username, and keyword are required."}), 400

    try:
        passwordLength = int(passwordLength)
        uppercaseCount = int(uppercaseCount)
        specialCount = int(specialCount)
    except (TypeError, ValueError):
        return jsonify({"message": "Length and counts must be numbers."}), 400

    accountKey = generateAccountKey()
    storeAccountEntry(
        accountName,
        userName,
        accountKey,
        keyword,
        passwordLength,
        uppercaseCount,
        specialCount,
    )
    password = getPassword(
        userName, keyword, accountKey, passwordLength, uppercaseCount, specialCount
    )
    return jsonify({"message": f"Generated password: {password}"})


@app.post("/api/get-password")
def getPasswordApi() -> Any:
    if not session.get("authenticated"):
        return jsonify({"message": "Not authenticated."}), 401

    payload = request.get_json(silent=True) or {}
    accountName = str(payload.get("accountName", "")).strip()
    userName = str(payload.get("userName", "")).strip()
    keyword = str(payload.get("keyword", "")).strip()

    if not accountName or not userName or not keyword:
        return jsonify({"message": "Account name, username, and keyword are required."}), 400

    try:
        entry = retrieveAccountEntry(accountName, userName, keyword)
    except KeyError as error:
        return jsonify({"message": str(error)}), 404

    accountKey = str(entry["accountKey"])
    passwordLength = _safeInt(entry.get("passwordLength"))
    uppercaseCount = _safeInt(entry.get("uppercaseCount"), 0) or 0
    specialCount = _safeInt(entry.get("specialCount"), 0) or 0
    if passwordLength is not None:
        password = getPassword(
            userName, keyword, accountKey, passwordLength, uppercaseCount, specialCount
        )
    else:
        password = getPassword(userName, keyword, accountKey)
    return jsonify({"message": f"Stored password: {password}"})


@app.post("/webauthn/register/options")
def registerOptions() -> Any:
    if _isIpHost():
        return jsonify({"message": "Use http://localhost:5001 for Touch ID."}), 400
    rpId = _currentRpId()
    expectedOrigin = _currentOrigin()
    existing = _loadCredential()
    userId = existing.get("userId") if existing else None
    if userId:
        userIdBytes = base64url_to_bytes(userId)
    else:
        userIdBytes = secrets.token_bytes(16)

    options = generate_registration_options(
        rp_id=rpId,
        rp_name=rpName,
        user_id=userIdBytes,
        user_name="keyweave-user",
        user_display_name="VaultLess User",
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.REQUIRED
        ),
    )

    session["registerChallenge"] = bytes_to_base64url(options.challenge)
    session["userId"] = bytes_to_base64url(userIdBytes)
    session["expectedOrigin"] = expectedOrigin
    session["rpId"] = rpId

    return jsonify(json.loads(options_to_json(options)))


@app.post("/webauthn/register/verify")
def registerVerify() -> Any:
    expectedChallenge = session.get("registerChallenge")
    userId = session.get("userId")
    expectedOrigin = session.get("expectedOrigin")
    rpId = session.get("rpId")
    if not expectedChallenge or not userId or not expectedOrigin or not rpId:
        return jsonify({"ok": False, "message": "Registration state missing."}), 400

    try:
        credential = _parseRegistrationCredential(request.data)
        verification = verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(expectedChallenge),
            expected_origin=expectedOrigin,
            expected_rp_id=rpId,
            require_user_verification=True,
        )
    except Exception as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    credentialData = {
        "userId": userId,
        "credentialId": bytes_to_base64url(verification.credential_id),
        "publicKey": bytes_to_base64url(verification.credential_public_key),
        "signCount": verification.sign_count,
    }
    _saveCredential(credentialData)
    session["authenticated"] = True

    return jsonify({"ok": True, "message": "Touch ID registered."})


@app.post("/webauthn/auth/options")
def authOptions() -> Any:
    if _isIpHost():
        return jsonify({"message": "Use http://localhost:5001 for Touch ID."}), 400
    rpId = _currentRpId()
    expectedOrigin = _currentOrigin()
    credentialData = _loadCredential()
    if not credentialData:
        return jsonify({"message": "No credential registered yet."}), 400

    allowCredentials = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(credentialData["credentialId"]))
    ]

    options = generate_authentication_options(
        rp_id=rpId,
        allow_credentials=allowCredentials,
        user_verification=UserVerificationRequirement.REQUIRED,
    )

    session["authChallenge"] = bytes_to_base64url(options.challenge)
    session["expectedOrigin"] = expectedOrigin
    session["rpId"] = rpId
    return jsonify(json.loads(options_to_json(options)))


@app.post("/webauthn/auth/verify")
def authVerify() -> Any:
    credentialData = _loadCredential()
    expectedChallenge = session.get("authChallenge")
    expectedOrigin = session.get("expectedOrigin")
    rpId = session.get("rpId")
    if not credentialData or not expectedChallenge or not expectedOrigin or not rpId:
        return jsonify({"ok": False, "message": "Authentication state missing."}), 400

    try:
        credential = _parseAuthenticationCredential(request.data)
        verification = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(expectedChallenge),
            expected_origin=expectedOrigin,
            expected_rp_id=rpId,
            credential_public_key=base64url_to_bytes(credentialData["publicKey"]),
            credential_current_sign_count=credentialData["signCount"],
            require_user_verification=True,
        )
    except Exception as error:
        return jsonify({"ok": False, "message": str(error)}), 400

    credentialData["signCount"] = verification.new_sign_count
    _saveCredential(credentialData)
    session["authenticated"] = True

    return jsonify({"ok": True, "message": "Touch ID verified."})


def _loadCredential() -> dict[str, Any] | None:
    if not credentialFile.exists():
        return None
    try:
        return json.loads(credentialFile.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _saveCredential(data: dict[str, Any]) -> None:
    credentialFile.write_text(json.dumps(data, ensure_ascii=True), encoding="utf-8")


def _parseRegistrationCredential(raw: bytes) -> RegistrationCredential:
    if hasattr(RegistrationCredential, "parse_raw"):
        return RegistrationCredential.parse_raw(raw)
    if hasattr(RegistrationCredential, "model_validate_json"):
        return RegistrationCredential.model_validate_json(raw)

    data = json.loads(raw.decode("utf-8"))
    idValue = data.get("id") or data.get("rawId") or data.get("raw_id")
    rawIdValue = data.get("rawId") or data.get("raw_id") or data.get("id")
    rawIdBytes = base64url_to_bytes(rawIdValue) if isinstance(rawIdValue, str) else rawIdValue
    responsePayload = data.get("response", {})
    clientData = responsePayload.get("clientDataJSON") or responsePayload.get("client_data_json")
    attestationObject = responsePayload.get("attestationObject") or responsePayload.get("attestation_object")
    response = AuthenticatorAttestationResponse(
        client_data_json=base64url_to_bytes(clientData) if isinstance(clientData, str) else clientData,
        attestation_object=base64url_to_bytes(attestationObject)
        if isinstance(attestationObject, str)
        else attestationObject,
        transports=responsePayload.get("transports"),
    )
    return RegistrationCredential(
        id=idValue,
        raw_id=rawIdBytes,
        response=response,
        authenticator_attachment=data.get("authenticatorAttachment")
        or data.get("authenticator_attachment"),
        type=data.get("type", "public-key"),
    )


def _parseAuthenticationCredential(raw: bytes) -> AuthenticationCredential:
    if hasattr(AuthenticationCredential, "parse_raw"):
        return AuthenticationCredential.parse_raw(raw)
    if hasattr(AuthenticationCredential, "model_validate_json"):
        return AuthenticationCredential.model_validate_json(raw)

    data = json.loads(raw.decode("utf-8"))
    idValue = data.get("id") or data.get("rawId") or data.get("raw_id")
    rawIdValue = data.get("rawId") or data.get("raw_id") or data.get("id")
    rawIdBytes = base64url_to_bytes(rawIdValue) if isinstance(rawIdValue, str) else rawIdValue
    responsePayload = data.get("response", {})
    clientData = responsePayload.get("clientDataJSON") or responsePayload.get("client_data_json")
    authenticatorData = responsePayload.get("authenticatorData") or responsePayload.get(
        "authenticator_data"
    )
    signature = responsePayload.get("signature")
    userHandle = responsePayload.get("userHandle") or responsePayload.get("user_handle")
    response = AuthenticatorAssertionResponse(
        client_data_json=base64url_to_bytes(clientData) if isinstance(clientData, str) else clientData,
        authenticator_data=base64url_to_bytes(authenticatorData)
        if isinstance(authenticatorData, str)
        else authenticatorData,
        signature=base64url_to_bytes(signature) if isinstance(signature, str) else signature,
        user_handle=base64url_to_bytes(userHandle) if isinstance(userHandle, str) else userHandle,
    )
    return AuthenticationCredential(
        id=idValue,
        raw_id=rawIdBytes,
        response=response,
        authenticator_attachment=data.get("authenticatorAttachment")
        or data.get("authenticator_attachment"),
        type=data.get("type", "public-key"),
    )




def _safeInt(value: object, default: int | None = None) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def _currentRpId() -> str:
    return request.host.split(":")[0]


def _currentOrigin() -> str:
    return request.host_url.rstrip("/")


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001"))
    app.run(host="::", port=port, debug=True)
