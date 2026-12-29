from src import schemas, database
from src.crypto import encryption

UNSET = object()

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

def update_vault_entry(entry_id, key, location=UNSET, username=UNSET, password=UNSET, path=""):
    try:
        if location is not UNSET or username is not UNSET or password is not UNSET:

            entry = database.get_entry(entry_id, path)

            if entry is None:
                return None
            if entry is False:
                return False

            encryption.decrypt(key, entry["nonce"], entry["ciphertext"], entry["authentication_tag"])

            if password is UNSET:

                new_password_data = {"ciphertext": entry["ciphertext"],
                                     "nonce": entry["nonce"],
                                     "authentication_tag": entry["authentication_tag"]}
            else:
                if not isinstance(password, str) or password.strip() == "":
                    return False
                bytes_password = password.encode("utf-8")
                new_password_data = encryption.encrypt(key, bytes_password)

            if location is UNSET:
                new_location = entry["location"]
            else:
                if not isinstance(location, str) or location.strip() == "":
                    return False
                new_location = location.strip()

            if username is UNSET:
                new_username = entry["username"]
            elif username is None:
                new_username = None
            elif not isinstance(username, str):
                return False
            elif username.strip() == "":
                new_username = None
            else:
                new_username = username.strip()

            updated_entry = database.update_entry(entry["id"], new_location, new_username, new_password_data["ciphertext"],
                                                  new_password_data["nonce"], new_password_data["authentication_tag"], path)
            return updated_entry
        else:
            return False
    except Exception:
        return False

def delete_vault_entry(entry_id, key, path=""):
    try:
        entry = database.get_entry(entry_id, path)
        if entry is None:
            return None
        if entry is False:
            return False

        encryption.decrypt(key, entry["nonce"], entry["ciphertext"], entry["authentication_tag"])
        return database.delete_entry(entry["id"], path)
    except Exception:
        return False