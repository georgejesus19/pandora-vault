import secrets
from src import database
from src import vault
import src.crypto.kfd as kfd
import src.crypto.encryption as encryption

DEFAULT_MEMORY_COST = kfd.DEFAULT_MEMORY_COST
DEFAULT_TIME_COST = kfd.DEFAULT_TIME_COST
DEFAULT_PARALLELISM = kfd.DEFAULT_PARALLELISM
SALT_LENGTH = kfd.SALT_LENGTH
NONCE_LENGTH = encryption.NONCE_LENGTH

def test_create_vault_entry(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    result = vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    entry = database.get_entry(1, str(db_path))

    assert result is True
    assert entry is not None
    assert entry is not False
    assert entry["location"] == "github"
    assert entry["username"] == "georgejesus"
    assert entry["ciphertext"] != b"SAMUMATE20"
    assert entry["ciphertext"]
    assert len(entry["nonce"]) == 12
    assert len(entry["authentication_tag"]) == 16

def test_create_vault_entry_invalid_location(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    result = vault.create_vault_entry("   ", "georgejesus", "SAMUMATE20", key, str(db_path))
    entries = database.get_all_entries(str(db_path))
    assert not result
    assert len(entries) == 0

def test_create_vault_entry_invalid_password(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    result = vault.create_vault_entry("github", "georgejesus", "   ", key, str(db_path))
    entries = database.get_all_entries(str(db_path))
    assert not result
    assert len(entries) == 0

def test_create_vault_entry_invalid_username(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    result = vault.create_vault_entry("github", 12345, "SAMUMATE20", key, str(db_path))
    entries = database.get_all_entries(str(db_path))

    assert not result
    assert len(entries) == 0

def test_create_vault_entry_invalid_key(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    result = vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", b'1452', str(db_path))
    entries = database.get_all_entries(str(db_path))

    assert not result
    assert len(entries) == 0

def test_create_vault_entry_invalid_path():
    db_path = "invalid/path133"
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    result = vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, db_path)
    assert not result

def test_create_vault_entry_password_encrypted(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    entry = database.get_entry(1, str(db_path))
    decrypted_data = encryption.decrypt(key, entry["nonce"], entry["ciphertext"], entry["authentication_tag"])

    assert entry["ciphertext"] != b"SAMUMATE20"
    assert decrypted_data == b"SAMUMATE20"

def test_get_vault_entry(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    entry_data = vault.get_vault_entry(1, key, str(db_path))
    assert entry_data is not None
    assert entry_data is not False
    assert entry_data["id"] == 1
    assert entry_data["location"] == "github"
    assert entry_data["username"] == "georgejesus"
    assert entry_data["password"] == b'SAMUMATE20'

def test_get_vault_entry_invalid_id(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    entry_data = vault.get_vault_entry(1, b'dummy_key', str(db_path))
    assert entry_data is None

def test_get_vault_entry_invalid_key(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    invalid_key = kfd.derive_key("VaultPassword1", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    entry_data = vault.get_vault_entry(1, invalid_key, str(db_path))
    assert entry_data is False

def test_get_vault_entry_invalid_path(tmp_path):
    db_path = tmp_path / "noneexiste" / "test_database.db"
    entry_data = vault.get_vault_entry(1, b'dummy_key', str(db_path))
    assert entry_data is False

def test_get_all_vault_entries(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    vault.create_vault_entry("gitlab", "georgehebo", "SAMUMATE21", key, str(db_path))
    vault.create_vault_entry("instagram", "georgehebo20", "SAMUMATE22", key, str(db_path))

    expected_locations = ["github", "gitlab", "instagram"]
    expected_usernames = ["georgejesus", "georgehebo", "georgehebo20"]
    expected_passwords = [b'SAMUMATE20', b'SAMUMATE21', b'SAMUMATE22']

    vault_entries = vault.get_all_vault_entries(key, str(db_path))
    assert vault_entries is not False
    assert len(vault_entries) == 3

    for i, entry in enumerate(vault_entries):
        assert entry["id"] == i + 1
        assert entry["username"] == expected_usernames[i]
        assert entry["location"] == expected_locations[i]
        assert entry["password"] == expected_passwords[i]

def test_get_all_vault_entries_empty(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    vault_entries = vault.get_all_vault_entries(b'dummy_key', str(db_path))
    assert len(vault_entries) == 0
    assert vault_entries == []

def test_get_all_vault_entries_invalid_key(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    dummy_key = kfd.derive_key("123VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)

    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    vault_entries = vault.get_all_vault_entries(dummy_key, str(db_path))

    assert vault_entries is False

def test_get_all_vault_entries_invalid_path(tmp_path):
    db_path = tmp_path / "noneexiste" / "test_database.db"
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault_entries = vault.get_all_vault_entries(key, str(db_path))
    assert vault_entries is False

def test_update_vault_entry_location(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    old_entry = database.get_entry(1, str(db_path))
    result = vault.update_vault_entry(1, key, location="gitlab", path=str(db_path))
    updated_entry = database.get_entry(1, str(db_path))


    assert result is True
    assert updated_entry["location"] == "gitlab"
    assert old_entry["ciphertext"] == updated_entry["ciphertext"]
    assert old_entry["nonce"] == updated_entry["nonce"]
    assert old_entry["authentication_tag"] == updated_entry["authentication_tag"]

def test_update_vault_entry_username(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, username="georgehebo", path=str(db_path))
    updated_entry = vault.get_vault_entry(1, key, str(db_path))
    assert result is True
    assert updated_entry["location"] == "github"
    assert updated_entry["password"] == b'SAMUMATE20'
    assert updated_entry["username"] == "georgehebo"

def test_update_vault_entry_remove_username(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, username=None, path=str(db_path))
    updated_entry = vault.get_vault_entry(1, key, str(db_path))
    assert result is True
    assert updated_entry["username"] is None
    assert updated_entry["location"] == "github"
    assert updated_entry["password"] == b'SAMUMATE20'

def test_update_vault_entry_password(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    old_ciphertext = database.get_entry(1, str(db_path))["ciphertext"]
    result = vault.update_vault_entry(1, key, password="SAMUMATE21", path=str(db_path))
    updated_entry = vault.get_vault_entry(1, key, str(db_path))
    updated_ciphertext = database.get_entry(1, str(db_path))["ciphertext"]
    assert result is True
    assert updated_entry["password"] == b'SAMUMATE21'
    assert updated_entry["username"] == "georgejesus"
    assert updated_entry["location"] == "github"
    assert old_ciphertext != updated_ciphertext

def test_update_vault_entry_all_fields(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, "gitlab", "georgehebo", "SAMUMATE21", str(db_path))
    updated_entry = vault.get_vault_entry(1, key, str(db_path))
    assert result is True
    assert updated_entry["location"] == "gitlab"
    assert updated_entry["username"] == "georgehebo"
    assert updated_entry["password"] == b'SAMUMATE21'

def test_update_vault_entry_invalid_id(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    result = vault.update_vault_entry(1, key, "github", "jonas", "JONAS1234", str(db_path))
    assert result is None

def test_update_vault_entry_invalid_key(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    invalid_key = kfd.derive_key("VaultPassword12", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, invalid_key, "github", "jonas", "JONAS1234", str(db_path))
    assert result is False

def test_update_vault_entry_invalid_path(tmp_path):
    db_path = tmp_path / "caminhoinexistente" / "test_database.db"
    result = vault.update_vault_entry(1, b'dummy_key', "github", "jonas", "JONAS1234", str(db_path))
    assert result is False

def test_update_vault_entry_invalid_location(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, location="  ", path=str(db_path))
    entry = vault.get_vault_entry(1, key, str(db_path))

    assert result is False
    assert entry["location"] == "github"

def test_update_vault_entry_invalid_password(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, password="  ", path=str(db_path))
    entry = vault.get_vault_entry(1, key, str(db_path))

    assert result is False
    assert entry["password"] == b'SAMUMATE20'

def test_update_vault_entry_invalid_username(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, username=1233, path=str(db_path))
    entry = vault.get_vault_entry(1, key, str(db_path))

    assert result is False
    assert entry["username"] == "georgejesus"

def test_update_vault_entry_no_fields(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    result = vault.update_vault_entry(1, key, path=str(db_path))
    entry = vault.get_vault_entry(1, key, str(db_path))
    assert result is False
    assert entry["location"] == "github"
    assert entry["username"] == "georgejesus"
    assert entry["password"] == b'SAMUMATE20'

def test_delete_vault_entry(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    delete_result = vault.delete_vault_entry(1, key, str(db_path))
    entry = vault.get_vault_entry(1, key, str(db_path))
    assert delete_result is True
    assert entry is None

def test_delete_vault_entry_invalid_id(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    delete_result = vault.delete_vault_entry(1, key, str(db_path))
    assert delete_result is None

def test_delete_vault_entry_invalid_key(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    invalid_key = kfd.derive_key("VaultPassword_12345", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    delete_result = vault.delete_vault_entry(1, invalid_key, str(db_path))
    entry = vault.get_vault_entry(1, key, str(db_path))
    assert delete_result is False
    assert entry is not None
    assert entry["password"] == b'SAMUMATE20'

def test_delete_vault_entry_invalid_path(tmp_path):
    db_path = tmp_path / "noneexistent" /"test_database.db"
    delete_result = vault.delete_vault_entry(1, b'dummy_key', str(db_path))
    assert delete_result is False

def test_delete_vault_entry_multiple_entries(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("VaultPassword", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    vault.create_vault_entry("github", "georgejesus", "SAMUMATE20", key, str(db_path))
    vault.create_vault_entry("gitlab", "georgehebo", "SAMUMATE21", key, str(db_path))
    vault.create_vault_entry("vault", "andre", "SAMUMATE22", key, str(db_path))
    delete_result = vault.delete_vault_entry(2, key, str(db_path))
    first_entry = vault.get_vault_entry(1, key, str(db_path))
    second_entry = vault.get_vault_entry(2, key, str(db_path))
    third_entry = vault.get_vault_entry(3, key, str(db_path))
    assert delete_result is True
    assert first_entry is not None
    assert second_entry is None
    assert third_entry is not None
    assert first_entry["password"] == b'SAMUMATE20'
    assert third_entry["password"] == b'SAMUMATE22'