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

def test_database_creation(tmp_path):
    db_path = tmp_path / "test_db.db"
    database_creation = database.initialize_database(str(db_path))
    assert database_creation

def test_database_entries(tmp_path):
    db_path = tmp_path / "test_db.db"
    expected_colunms = ["id", "location", "username", "ciphertext",
                        "nonce", "authentication_tag", "created_at", "updated_at"]
    database.initialize_database(str(db_path))
    connection = database.open_connection(str(db_path))
    cursor = connection.cursor()
    info = cursor.execute("PRAGMA table_info('entries')").fetchall()
    database.close_connection(connection)

    columns_name = [line["name"] for line in info]
    assert expected_colunms == columns_name

def test_create_entry(tmp_path):
    db_path = tmp_path / "test_db.db"
    database.initialize_database(str(db_path))
    salt =  secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword1234", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data')
    entry = database.create_entry("github", "georgehebo", encrypted_data["ciphertext"],
                                  encrypted_data["nonce"], encrypted_data["authentication_tag"],
                                  str(db_path))
    assert entry

def test_create_entry_data(tmp_path):
    db_path = tmp_path / "test_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword1234", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data')
    database.create_entry("github", "georgehebo", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))
    connection = database.open_connection(str(db_path))
    cursor = connection.cursor()
    query = "SELECT * FROM entries"
    entry = cursor.execute(query).fetchone()
    database.close_connection(connection)

    assert entry["created_at"]
    assert entry["updated_at"]
    assert entry["location"] == "github"
    assert entry["username"] == "georgehebo"
    assert entry["ciphertext"] == encrypted_data["ciphertext"]
    assert entry["nonce"] == encrypted_data["nonce"]
    assert entry["authentication_tag"] == encrypted_data["authentication_tag"]

def test_create_entry_invalid_db_path():
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword1234", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data')
    entry = database.create_entry("github", "georgehebo", encrypted_data["ciphertext"],
                                  encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          "invalid/path/database.db")
    assert not entry

def test_get_entry(tmp_path):
    db_path = tmp_path / "fake_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword123", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data')
    database.create_entry("Santander", "georgejesus", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))
    query = "SELECT id FROM entries where location = ? AND username = ?"
    connection = database.open_connection(str(db_path))
    cursor = connection.cursor()
    entry_id = cursor.execute(query, ("Santander", "georgejesus")).fetchone()
    database.close_connection(connection)

    entry = database.get_entry(entry_id["id"], str(db_path))

    assert entry["location"] == "Santander"
    assert entry["username"] == "georgejesus"
    assert entry["ciphertext"] == encrypted_data["ciphertext"]
    assert entry["nonce"] == encrypted_data["nonce"]
    assert entry["authentication_tag"] == encrypted_data["authentication_tag"]

def test_get_entry_invalid_id(tmp_path):
    db_path = tmp_path / "fake_database1.db"
    database.initialize_database(str(db_path))
    entry = database.get_entry(-999, str(db_path))
    assert entry is None

def test_get_entry_invalid_db_path():
    db_path = "invalid_database.db/folder_error"
    entry = database.get_entry(1, str(db_path))
    assert not entry

def test_get_all_entries(tmp_path):
    db_path = tmp_path / "fake_database.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword090", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data')
    database.create_entry("Git", "georgehebo", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))

    database.create_entry("GitLab", "georgedejesus", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))

    database.create_entry("GitHub", "georgejesus", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))

    entries = database.get_all_entries(str(db_path))

    assert len(entries) == 3

def test_get_all_entries_empty_return(tmp_path):
    db_path = tmp_path / "test_db.db"
    database.initialize_database(str(db_path))
    entries = database.get_all_entries(str(db_path))
    assert len(entries) == 0

def test_get_all_entries_check_entries_values(tmp_path):
    db_path = tmp_path / "test_db1.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword090", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data1 = encryption.encrypt(key, b'Test data1')
    encrypted_data2 = encryption.encrypt(key, b'Test data2')
    encrypted_data3 = encryption.encrypt(key, b'Test data3')
    database.create_entry("Git", "georgehebo", encrypted_data1["ciphertext"],
                          encrypted_data1["nonce"], encrypted_data1["authentication_tag"],
                          str(db_path))

    database.create_entry("GitLab", "georgedejesus", encrypted_data2["ciphertext"],
                          encrypted_data2["nonce"], encrypted_data2["authentication_tag"],
                          str(db_path))

    database.create_entry("GitHub", "georgejesus", encrypted_data3["ciphertext"],
                          encrypted_data3["nonce"], encrypted_data3["authentication_tag"],
                          str(db_path))

    locations = ["Git", "GitLab", "GitHub"]
    usernames = ["georgehebo", "georgedejesus", "georgejesus"]
    encrypted_data_records = [encrypted_data1, encrypted_data2, encrypted_data3]

    entries = database.get_all_entries(str(db_path))

    assert len(entries) == 3

    for i, entry in enumerate(entries):
        assert entry["location"] == locations[i]
        assert entry["username"] == usernames[i]
        assert entry["ciphertext"] == encrypted_data_records[i]["ciphertext"]
        assert entry["nonce"] == encrypted_data_records[i]["nonce"]
        assert entry["authentication_tag"] == encrypted_data_records[i]["authentication_tag"]

def test_get_all_entries_invalid_db_path():
    db_path = "invalid_database.db/folder_error"
    entries = database.get_all_entries(str(db_path))
    assert entries is False

def test_update_entry(tmp_path):
    db_path = tmp_path / "test_db.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword090", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data1')
    database.create_entry("GitLab", "georgedejesus", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))

    original_entry = database.get_entry(1, str(db_path))
    replace_data = encryption.encrypt(key, b'Test data2')
    result = database.update_entry(original_entry["id"], "GitHub", "Hebo",
                                   replace_data["ciphertext"], replace_data["nonce"], replace_data["authentication_tag"],
                                   str(db_path))

    updated_entry = database.get_entry(1, str(db_path))

    assert result
    assert updated_entry["location"] == "GitHub"
    assert updated_entry["username"] == "Hebo"
    assert updated_entry["ciphertext"] != encrypted_data["ciphertext"]
    assert updated_entry["nonce"] != encrypted_data["nonce"]
    assert updated_entry["authentication_tag"] != encrypted_data["authentication_tag"]
    assert original_entry["created_at"] == updated_entry["created_at"]

def test_update_entry_invalid_id(tmp_path):
    db_path = tmp_path / "test_db.db"
    database.initialize_database(str(db_path))
    result = database.update_entry(1, "GitHub", "Hebo",
                                   b'11', b'11',
                                   b'11',
                                   str(db_path))
    assert not result

def test_update_entry_invalid_path():
    db_path = "invalid_path/bad_path"
    result = database.update_entry(1, "GitHub", "Hebo",
                                   b'11', b'12',
                                   b'34', db_path)
    assert not result

def test_delete_entry(tmp_path):
    db_path = tmp_path / "test_db.db"
    database.initialize_database(str(db_path))
    salt = secrets.token_bytes(SALT_LENGTH)
    key = kfd.derive_key("MyPassword090", salt,
                         DEFAULT_MEMORY_COST, DEFAULT_TIME_COST,
                         DEFAULT_PARALLELISM)
    encrypted_data = encryption.encrypt(key, b'Test data1')
    database.create_entry("GitLab", "georgedejesus", encrypted_data["ciphertext"],
                          encrypted_data["nonce"], encrypted_data["authentication_tag"],
                          str(db_path))

    result = database.delete_entry(1, str(db_path))
    assert result

def test_delete_invalid_entry(tmp_path):
    db_path = tmp_path / "test_db.db"
    database.initialize_database(str(db_path))
    result = database.delete_entry(1, str(db_path))
    assert not result

def test_delete_invalid_entry_path():
    db_path = "invalid/path"
    result = database.delete_entry(1, str(db_path))
    assert not result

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
