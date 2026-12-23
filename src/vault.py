import schemas
import database
import crypto.encryption as encryption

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