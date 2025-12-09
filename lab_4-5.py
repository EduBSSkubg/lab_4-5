import os
import json
import time
import logging
import secrets
import base64
from dataclasses import dataclass, asdict
from typing import Tuple

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, padding, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_METADATA_FILE = "keys.json"

LOG_FILE = "crypto.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)



@dataclass
class KeyMetadata:
    key_id: str
    created_at: float
    status: str = "active"  

def load_all_keys() -> dict:
    
    if not os.path.exists(KEY_METADATA_FILE):
        return {}
    with open(KEY_METADATA_FILE, "r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError:
            return {}
    return {k: KeyMetadata(**v) for k, v in data.items()}

def save_all_keys(keys: dict) -> None:
    
    data = {k: asdict(v) for k, v in keys.items()}
    with open(KEY_METADATA_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def register_new_key() -> str:
   
    keys = load_all_keys()
    key_id = secrets.token_hex(16)  
    keys[key_id] = KeyMetadata(key_id=key_id, created_at=time.time())
    save_all_keys(keys)
    logging.info("New key registered: %s", key_id)
    return key_id

def retire_key(key_id: str) -> None:
    
    keys = load_all_keys()
    if key_id in keys:
        keys[key_id].status = "retired"
        save_all_keys(keys)
        logging.info("Key retired: %s", key_id)

def derive_key_from_password(password: str, salt: bytes, iterations: int = 200_000, key_len: int = 32) -> bytes:
    
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_len,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))

def b64e(b: bytes) -> str:
    
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    
    return base64.b64decode(s.encode("utf-8"))



def encrypt_cbc(plaintext: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
    
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(iv + ciphertext)
    mac = h.finalize()

    return iv, ciphertext, mac

def decrypt_cbc(iv: bytes, ciphertext: bytes, mac: bytes, key: bytes) -> bytes:
    
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(iv + ciphertext)
    try:
        h.verify(mac)
    except Exception as e:
        raise ValueError("Integrity check failed (HMAC mismatch)") from e

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext



def encrypt_gcm(plaintext: bytes, key: bytes) -> Tuple[bytes, bytes, bytes]:
   
    nonce = secrets.token_bytes(12) 
    aesgcm = AESGCM(key)
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
    ciphertext, tag = ct_with_tag[:-16], ct_with_tag[-16:]
    return nonce, ciphertext, tag

def decrypt_gcm(nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
    
    aesgcm = AESGCM(key)
    ct_with_tag = ciphertext + tag
    try:
        plaintext = aesgcm.decrypt(nonce, ct_with_tag, None)
    except Exception as e:
        raise ValueError("Integrity/authentication failed (GCM tag invalid)") from e
    return plaintext



def encrypt_file(path: str, password: str, mode: str = "GCM") -> str:
    
    if mode not in ("GCM", "CBC"):
        raise ValueError("Unsupported mode")

    with open(path, "rb") as f:
        data = f.read()

    
    salt = secrets.token_bytes(16)
    iterations = 200_000
    key_len = 32  
    key = derive_key_from_password(password, salt, iterations=iterations, key_len=key_len)

    
    key_id = register_new_key()

    if mode == "GCM":
        nonce, ciphertext, tag = encrypt_gcm(data, key)
        crypto_section = {
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
            "tag": b64e(tag),
        }
    else:
        iv, ciphertext, mac = encrypt_cbc(data, key)
        crypto_section = {
            "iv": b64e(iv),
            "ciphertext": b64e(ciphertext),
            "mac": b64e(mac),
        }

    
    envelope = {
        "mode": mode,
        "key_id": key_id,
        "kdf": {
            "salt": b64e(salt),
            "iterations": iterations,
            "key_len": key_len,
        },
        "crypto": crypto_section,
        "original_name": os.path.basename(path),
    }

    out_path = path + ".enc"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)

    logging.info("Encrypted file %s -> %s using %s", path, out_path, mode)
    print(f"[+] Файл зашифровано ({mode}), результат: {out_path}")
    return out_path

def decrypt_file(path: str, password: str) -> str:
    
    with open(path, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    mode = envelope["mode"]
    kdf_info = envelope["kdf"]
    salt = b64d(kdf_info["salt"])
    iterations = kdf_info["iterations"]
    key_len = kdf_info["key_len"]

    key = derive_key_from_password(password, salt, iterations=iterations, key_len=key_len)
    crypto = envelope["crypto"]

    if mode == "GCM":
        nonce = b64d(crypto["nonce"])
        ciphertext = b64d(crypto["ciphertext"])
        tag = b64d(crypto["tag"])
        plaintext = decrypt_gcm(nonce, ciphertext, tag, key)
    elif mode == "CBC":
        iv = b64d(crypto["iv"])
        ciphertext = b64d(crypto["ciphertext"])
        mac = b64d(crypto["mac"])
        plaintext = decrypt_cbc(iv, ciphertext, mac, key)
    else:
        raise ValueError("Unsupported mode in file")

    original_name = envelope.get("original_name", "decrypted.out")
    out_path = os.path.join(os.path.dirname(path), original_name + ".dec")

    with open(out_path, "wb") as f:
        f.write(plaintext)

    logging.info("Decrypted file %s -> %s using %s", path, out_path, mode)
    print(f"[+] Файл розшифровано ({mode}), результат: {out_path}")

    
    key_id = envelope.get("key_id")
    if key_id:
        retire_key(key_id)

    return out_path



def measure_performance(file_path: str, password: str) -> None:
    
    results = []

    for mode in ("CBC", "GCM"):
        t0 = time.perf_counter()
        enc_path = encrypt_file(file_path, password, mode=mode)
        t1 = time.perf_counter()
        dec_path = decrypt_file(enc_path, password)
        t2 = time.perf_counter()

        
        os.remove(enc_path)
        os.remove(dec_path)

        enc_time = (t1 - t0) * 1000  =
        dec_time = (t2 - t1) * 1000
        results.append((mode, enc_time, dec_time))

    print("\n=== Результати продуктивності для файлу:", file_path, "===")
    print("Режим\tШифрування (мс)\tДешифрування (мс)")
    for mode, et, dt in results:
        print(f"{mode}\t{et:.2f}\t\t{dt:.2f}")

    logging.info("Performance test done for %s", file_path)



def tamper_file(path: str) -> None:
    
    with open(path, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    crypto = envelope["crypto"]
    
    ct_bytes = bytearray(b64d(crypto["ciphertext"]))
    if len(ct_bytes) > 0:
        ct_bytes[0] ^= 0xFF  

    crypto["ciphertext"] = b64e(bytes(ct_bytes))
    envelope["crypto"] = crypto

    with open(path, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)

    logging.warning("Tampered encrypted file %s", path)
    print("[!] Файл штучно пошкоджено (підміна шифртексту).")



def main():
    while True:
        print("\n=== Lab 4-5 BSS ===")
        print("1) Зашифрувати файл")
        print("2) Розшифрувати файл")
        print("3) Виміряти продуктивність (CBC vs GCM)")
        print("4) Імітувати підміну зашифрованого файлу")
        print("5) Вихід")

        choice = input("Оберіть пункт: ").strip()

        if choice == "1":
            path = input("Вкажіть шлях до файлу для шифрування: ").strip()
            mode = input("Режим (CBC/GCM, за замовчуванням GCM): ").strip().upper() or "GCM"
            password = input("Введіть пароль: ").strip()
            try:
                encrypt_file(path, password, mode=mode)
            except Exception as e:
                logging.exception("Encryption failed")
                print("Помилка при шифруванні:", e)

        elif choice == "2":
            path = input("Вкажіть шлях до .enc файлу: ").strip()
            password = input("Введіть пароль: ").strip()
            try:
                decrypt_file(path, password)
            except Exception as e:
                logging.exception("Decryption failed")
                print("Помилка при дешифруванні:", e)

        elif choice == "3":
            path = input("Вкажіть шлях до файлу для тесту продуктивності: ").strip()
            password = input("Введіть пароль: ").strip()
            try:
                measure_performance(path, password)
            except Exception as e:
                logging.exception("Performance test failed")
                print("Помилка при тесті продуктивності:", e)

        elif choice == "4":
            path = input("Вкажіть шлях до .enc файлу для підміни: ").strip()
            try:
                tamper_file(path)
                print("Тепер спробуйте розшифрувати цей файл (пункт 2) і подивіться на помилку.")
            except Exception as e:
                logging.exception("Tamper failed")
                print("Помилка при підміні:", e)

        elif choice == "5":
            print("Вихід.")
            break
        else:
            print("Невідомий пункт меню.")

if __name__ == "__main__":
    main()
