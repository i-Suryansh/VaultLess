# VaultLess

VaultLess is a deterministic password generator + vault with both a CLI and a Flask web UI. It derives passwords from a user-provided keyword, username, and a per-account secret key, then regenerates the same password on demand. The web UI is protected with WebAuthn so you can use Touch ID on macOS.

## Features

- Deterministic password generation.
- Per-account policy: length, uppercase count, special character count.
- Encrypted vault file (`passwords.txt`).
- CLI for quick access.
- Flask web UI protected with Touch ID via WebAuthn.

## How It Works

- When you create an entry, VaultLess generates a random `accountKey`.
- The password is deterministically derived from `username + keyword + accountKey` and your policy.
- The `accountKey` and policy are stored (encrypted) in `passwords.txt`.
- When you retrieve a password, VaultLess decrypts the entry using your keyword and re-derives the password.

Important: if you forget your keyword, the entry cannot be recovered.

## Requirements

- Python 3.10+
- macOS for Touch ID (for the web UI)

## Setup

Create and activate a virtual environment, then install dependencies:

```bash
python3 -m venv keyWeaveVenv
source keyWeaveVenv/bin/activate
pip install -r requirements.txt
```

## CLI Usage

Run the CLI:

```bash
python cli.py
```

When setting a password, the CLI will ask for account name, username, keyword, password length, uppercase count, and special character count. When retrieving, it will ask for the account name, username, and keyword.

## Web UI (Touch ID)

Start the Flask app:

```bash
python app.py
```

Open in your browser:

```
http://localhost:5001/login
```

Notes: Use `localhost`, not `127.0.0.1`, for WebAuthn. Port `5000` may be occupied by macOS AirPlay. The app defaults to `5001`. Register Touch ID once, then sign in to access the vault UI.

## Vault Reset

To clear all stored entries, delete `passwords.txt` or empty the file. It will be recreated automatically on the next save.

## File Overview

- `core.py`: password derivation, encryption helpers, account key generator.
- `keyfetcher.py`: encrypted storage and retrieval of account entries.
- `cli.py`: terminal interface.
- `app.py`: Flask web UI with WebAuthn.
- `passwords.txt`: encrypted vault data.
- `webauthn_credentials.json`: stored WebAuthn credential.

## Security Notes

- Keep your keyword safe. It is required to decrypt entries.
- The web app uses a development secret key by default. Set a secure `app.secret_key` before real use.
- WebAuthn requires a secure context. `http://localhost` is allowed for local development.

## Troubleshooting

- If `http://localhost:5001/login` returns a 403, another service is on that port. Change the port by setting `PORT`:

```bash
PORT=5002 python app.py
```

- If Touch ID fails, ensure you are using `localhost` and a WebAuthn-capable browser (Safari or Chrome).
