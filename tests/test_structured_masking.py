import pytest

import netaudit_exposure as exposure


@pytest.mark.parametrize("body", [
    "user,password\nsample,private-example\n",
    '"name";"password";"role"\r\n"demo";"private-example";"owner"',
    'name,token,role\ndemo,"private-example\nsecond-line",owner',
    "INSERT INTO users (username, password) VALUES ('demo', 'private-example');",
    "COPY users (name, password) FROM stdin;\ndemo\tprivate-example",
    "ALTER ROLE demo WITH PASSWORD 'private-example';",
    "  requirepass private-example",
    "password    private-example other text",
    "auth_basic_user_file\tprivate-example",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nprivate-example\n-----END PGP PRIVATE KEY BLOCK-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nprivate-example",
])
def test_mask_before_storing_evidence(body):
    response = dict(status=200, ctype="text/plain", body=body, data=body.encode())
    safe = exposure.evidence("https://example.com/data", response)
    assert "private-example" not in str(safe)
    assert "second-line" not in str(safe)
    assert exposure.MASK in safe["snippet"]
    assert exposure.redact(body, mask=False) == body


def test_public_columns_remain_visible():
    text = "city,country\nWarsaw,Poland"
    assert exposure.redact(text) == text


@pytest.mark.parametrize("body", [
    "SetEnv DB_PASSWORD example-hidden",
    '\ufeff  sEtEnV  "DB_PASSWORD"  "example-hidden"',
    "php_value mysql.default_password example-hidden",
    "  PHP_ADMIN_VALUE\tpdo.dsn.app\texample-hidden",
    "SetEnv DB_PASSWORD first\\\n  example-hidden",
    "<?php mysqli_connect('db', 'user', 'example-hidden');",
    "<?php $db = new \\PDO(\n  'driver', 'user',\n  'example-hidden');",
    "<?php $db = new mysqli('db', 'user', 'example-hidden');",
    "<?php $db->real_connect('db', 'user', 'example-hidden');",
    "<?php mysql_pconnect('db', 'user', 'example-hidden",
    "database:\n  password: |\n    example-hidden\n    second-line",
    "database:\r\n  'password': >- # folded\r\n    example-hidden",
    '  "password": |2-\n    example-hidden',
    "password: &setting !!str >+\n  example-hidden",
    "password:\n  - |\n    example-hidden",
])
def test_config_snippets_are_masked_before_truncation(body):
    response = dict(status=200, ctype="text/plain", body=body, data=body.encode())
    url = "https://example.com/settings"
    safe = exposure.evidence(url, response)
    assert safe["snippet"] == exposure.MASK
    assert safe["size"] == len(response["data"])
    assert "example-hidden" not in exposure.redact(body)
    assert exposure.redact(body, mask=False) == body
    assert "example-hidden" in exposure.evidence(url, response, mask=False)["snippet"]


def test_plain_configuration_is_still_readable():
    text = "DB_HOST: db.example.com\nAPP_DEBUG: false\n# route -> local"
    assert exposure.redact(text) == text
