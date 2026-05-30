from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from core import decryptJsonString, encryptJsonString

_passwordsFile = Path("passwords.txt")

def _readLines() -> list[str]:
    if not _passwordsFile.exists():
        return []
    return [line.strip() for line in _passwordsFile.read_text(encoding="utf-8").splitlines()]

def _writeLines(lines: Iterable[str]) -> None:
    cleaned = [line for line in lines if line]
    _passwordsFile.write_text("\n".join(cleaned) + ("\n" if cleaned else ""), encoding="utf-8")

def _parseEntry(jsonString: str) -> dict[str, object] | None:
    try:
        entry = json.loads(jsonString)
    except json.JSONDecodeError:
        return None
    if not isinstance(entry, dict):
        return None

    normalizedEntry: dict[str, object] = {
        "accountName": entry.get("accountName", entry.get("accountname")),
        "userName": entry.get("userName", entry.get("username")),
        "accountKey": entry.get("accountKey", entry.get("password")),
        "passwordLength": entry.get("passwordLength"),
        "uppercaseCount": entry.get("uppercaseCount"),
        "specialCount": entry.get("specialCount"),
    }
    if not {"accountName", "userName", "accountKey"}.issubset(normalizedEntry.keys()):
        return None

    return {
        "accountName": str(normalizedEntry["accountName"]),
        "userName": str(normalizedEntry["userName"]),
        "accountKey": str(normalizedEntry["accountKey"]),
        "passwordLength": normalizedEntry.get("passwordLength"),
        "uppercaseCount": normalizedEntry.get("uppercaseCount"),
        "specialCount": normalizedEntry.get("specialCount"),
    }


def _decryptEntry(encryptedLine: str, keyword: str) -> dict[str, object] | None:
    try:
        decrypted = decryptJsonString(encryptedLine, keyword)
    except Exception:
        return None
    return _parseEntry(decrypted)

def storeAccountEntry(
    accountName: str,
    userName: str,
    accountKey: str,
    keyword: str,
    passwordLength: int,
    uppercaseCount: int,
    specialCount: int,
) -> None:
    """
    Store an account key for the given account and username.
    Creates the text file if it doesn't exist.
    If an entry already exists (for the same keyword), it is replaced.
    """
    normalizedAccount = str(accountName)
    normalizedUser = str(userName)

    lines = _readLines()
    remaining: list[str] = []
    for line in lines:
        if not line:
            continue

        entry = _decryptEntry(line, keyword)
        if entry and entry["accountName"] == normalizedAccount and entry["userName"] == normalizedUser:
            continue
        remaining.append(line)

    newEntry = {
        "accountName": normalizedAccount,
        "userName": normalizedUser,
        "accountKey": str(accountKey),
        "passwordLength": int(passwordLength),
        "uppercaseCount": int(uppercaseCount),
        "specialCount": int(specialCount),
    }
    encryptedLine = encryptJsonString(json.dumps(newEntry, ensure_ascii=True), keyword)
    remaining.append(encryptedLine)
    _writeLines(remaining)

def retrieveAccountEntry(accountName: str, userName: str, keyword: str) -> dict[str, object]:
    """
    Retrieve the stored account key for the given account and username.
    Raises KeyError if no match is found.
    """
    normalizedAccount = str(accountName)
    normalizedUser = str(userName)

    for line in _readLines():
        if not line:
            continue

        entry = _decryptEntry(line, keyword)
        if entry and entry["accountName"] == normalizedAccount and entry["userName"] == normalizedUser:
            return entry

    raise KeyError(
        f"No account key found for account '{accountName}' and user '{userName}'."
    )


def storeAccountKey(accountName: str, userName: str, accountKey: str, keyword: str) -> None:
    storeAccountEntry(accountName, userName, accountKey, keyword, 16, 0, 0)


def retrieveAccountKey(accountName: str, userName: str, keyword: str) -> str:
    entry = retrieveAccountEntry(accountName, userName, keyword)
    return str(entry["accountKey"])
