from src import schemas, database
from src.crypto import encryption

def create_vault_entry(location, username, password, key, path=""):
    try:
        if not schemas.validate_entry_input(location, username, password):
            return False
        bytes_password = password.encode("utf-8")
        encrypted_data = encryption.encrypt(key, bytes_password)
        result = database.create_entry(location, username, encrypted_data["ciphertext"],
                                       encrypted_data["nonce"], encrypted_data["authentication_tag"], path)
        return result
    except Exception:
        return False

def get_vault_entry(entry_id, key, path=""):
    try:
        entry = database.get_entry(entry_id, path)
        if entry is None:
            return None
        if not entry:
            return False

        password = encryption.decrypt(key, entry["nonce"], entry["ciphertext"], entry["authentication_tag"])

        return {
            "id": entry["id"],
            "location": entry["location"],
            "username": entry["username"],
            "password": password,
            "created_at": entry["created_at"],
            "updated_at": entry["updated_at"]
            }
    except Exception:
        return False

def get_all_vault_entries(key, path=""):
    try:
        vault_entries = []
        entries = database.get_all_entries(path)

        if entries is False:
            return False

        if len(entries) == 0:
            return []

        for entry in entries:
            password = encryption.decrypt(key, entry["nonce"], entry["ciphertext"], entry["authentication_tag"])
            vault_entries.append({
                "id": entry["id"],
                "location": entry["location"],
                "username": entry["username"],
                "password": password,
                "created_at": entry["created_at"],
                "updated_at": entry["updated_at"]
            })
        return vault_entries
    except Exception:
        return False