from cryptography.hazmat.primitives.ciphers.aead import AESGCM as AES
import base64
import hashlib
import secrets
import string

def getPassword(
    username,
    keyword,
    accountKey,
    passwordLength: int | None = None,
    uppercaseCount: int = 0,
    specialCount: int = 0,
):
    if passwordLength is None:
        return _getLegacyPassword(username, keyword, accountKey)
    return _getPolicyPassword(
        username,
        keyword,
        accountKey,
        passwordLength,
        uppercaseCount,
        specialCount,
    )


def generateAccountKey(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _getLegacyPassword(username, keyword, accountKey):
    key = hashlib.pbkdf2_hmac(
        "sha256", keyword.encode(), accountKey.encode(), 100000, dklen=32
    )

    aesgcm = AES(key)
    nonce = b"\x00" * 12
    plaintext = f"{username}:{accountKey}".encode()
    encrypted = aesgcm.encrypt(nonce, plaintext, None)
    return base64.urlsafe_b64encode(encrypted).decode()[:16]


def _getPolicyPassword(
    username,
    keyword,
    accountKey,
    passwordLength: int,
    uppercaseCount: int,
    specialCount: int,
):
    if passwordLength <= 0:
        raise ValueError("Password length must be greater than 0.")
    if uppercaseCount < 0 or specialCount < 0:
        raise ValueError("Counts must be non-negative.")
    if uppercaseCount + specialCount > passwordLength:
        raise ValueError("Uppercase + special count cannot exceed length.")

    lowercaseCount = max(passwordLength - uppercaseCount - specialCount, 0)

    uppercase = string.ascii_uppercase
    lowercase = string.ascii_lowercase
    digits = string.digits
    specials = "!@#$%^&*()-_=+[]{};:,.?"
    allChars = lowercase + uppercase + digits + specials

    seed = hashlib.sha256(
        f"{username}|{keyword}|{accountKey}".encode("utf-8")
    ).digest()

    def nextInt(maxValue: int, counter: int) -> int:
        digest = hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        return int.from_bytes(digest[:4], "big") % maxValue

    passwordChars: list[str] = []
    counter = 0

    for _ in range(uppercaseCount):
        passwordChars.append(uppercase[nextInt(len(uppercase), counter)])
        counter += 1

    for _ in range(specialCount):
        passwordChars.append(specials[nextInt(len(specials), counter)])
        counter += 1

    for _ in range(lowercaseCount):
        passwordChars.append(lowercase[nextInt(len(lowercase), counter)])
        counter += 1

    while len(passwordChars) < passwordLength:
        passwordChars.append(allChars[nextInt(len(allChars), counter)])
        counter += 1

    for i in range(len(passwordChars) - 1, 0, -1):
        j = nextInt(i + 1, counter)
        counter += 1
        passwordChars[i], passwordChars[j] = passwordChars[j], passwordChars[i]

    return "".join(passwordChars[:passwordLength])

def encryptJsonString(jsonString, keyword):
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", keyword.encode(), salt, 100000, dklen=32)
    aesgcm = AES(key)
    ciphertext = aesgcm.encrypt(nonce, jsonString.encode(), None)
    payload = salt + nonce + ciphertext
    return base64.urlsafe_b64encode(payload).decode()

def decryptJsonString(token, keyword):
    payload = base64.urlsafe_b64decode(token.encode())
    if len(payload) < 28:
        raise ValueError("Encrypted payload is too short.")
    salt = payload[:16]
    nonce = payload[16:28]
    ciphertext = payload[28:]
    key = hashlib.pbkdf2_hmac("sha256", keyword.encode(), salt, 100000, dklen=32)
    aesgcm = AES(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode()


if __name__ == "__main__":
    username = input("Enter Username : ")
    keyword = input("Enter Keyword : ")
    accountKey = "1234"

    cipher = getPassword(username, keyword, accountKey)
    print(cipher)
