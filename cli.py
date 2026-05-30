from __future__ import annotations

from core import generateAccountKey, getPassword
from keyfetcher import retrieveAccountEntry, storeAccountEntry


def _promptChoice() -> str:
    while True:
        print("Choose an option:")
        print("1. Set a new password")
        print("2. Retrieve a password")
        choice = input("Enter 1 or 2: ").strip()
        if choice in {"1", "2"}:
            return choice
        print("Invalid choice. Please enter 1 or 2.")


def _handleSetPassword() -> None:
    accountName = input("Enter account name: ").strip()
    userName = input("Enter username: ").strip()
    keyword = input("Enter keyword: ").strip()
    lengthInput = input("Enter password length: ").strip()
    uppercaseInput = input("Enter number of uppercase letters: ").strip()
    specialInput = input("Enter number of special characters: ").strip()

    if not accountName or not userName or not keyword:
        print("Account name, username, and keyword are required.")
        return

    try:
        passwordLength = int(lengthInput)
        uppercaseCount = int(uppercaseInput)
        specialCount = int(specialInput)
    except ValueError:
        print("Length, uppercase count, and special count must be numbers.")
        return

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
    generatedPassword = getPassword(
        userName, keyword, accountKey, passwordLength, uppercaseCount, specialCount
    )
    print("Account key stored successfully.")
    print(f"Generated password: {generatedPassword}")


def _handleRetrievePassword() -> None:
    accountName = input("Enter account name: ").strip()
    userName = input("Enter username: ").strip()
    keyword = input("Enter keyword: ").strip()

    if not accountName or not userName or not keyword:
        print("Account name, username, and keyword are required.")
        return

    try:
        entry = retrieveAccountEntry(accountName, userName, keyword)
    except KeyError as error:
        print(str(error))
        return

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
    print(f"Stored password: {password}")


def main() -> None:
    choice = _promptChoice()
    if choice == "1":
        _handleSetPassword()
    else:
        _handleRetrievePassword()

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

if __name__ == "__main__":
    main()


