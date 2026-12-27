"""Evidence must never become a leak itself: passwords, keys and hashes are masked (principle 6)."""
import pytest

import netaudit_exposure as exq

MASK = "••••••"


def test_masks_key_value_pairs_in_config_files():
    text = "DB_HOST=localhost\nDB_PASSWORD=Sup3rS3cret!\nAPI_KEY = abcdef123456\n"
    out = exq.redact(text)
    assert "Sup3rS3cret" not in out
    assert "abcdef123456" not in out
    assert "DB_PASSWORD=" + MASK in out
    assert "DB_HOST=localhost" in out          # non-secret lines stay readable


def test_masks_php_define_and_array_literals():
    text = "define('DB_PASSWORD', 'hunter2hunter2');\n$dbpass = 'Pass4Db!';\n'password' => 'ArrPass77',"
    out = exq.redact(text)
    for secret in ("hunter2hunter2", "Pass4Db!", "ArrPass77"):
        assert secret not in out


@pytest.mark.parametrize("text, secret", [
    ("$db['default']['password'] = 'CiPass123';", "CiPass123"),
    ('$db["default"]["password"] = "DqPass456";', "DqPass456"),
    ("$db['password']='NoSpace789';", "NoSpace789"),
    ("$config['db_pass'] => 'P@ssw0rd99';", "P@ssw0rd99"),
    ("$cfg['db']['pass'] = 'ShortKey11';", "ShortKey11"),
    ("$_ENV['DB_PASSWORD'] = 'EnvPass22';", "EnvPass22"),
    ("$settings['auth_key'] = 'AuthKey33';", "AuthKey33"),
    ("$conf[password] = 'Bare44Pass';", "Bare44Pass"),
    ('"password" => "DblArrow55",', "DblArrow55"),
    ("$db = array('hostname' => 'localhost', 'password' => 'ArrIn66',);", "ArrIn66"),
])
def test_masks_php_array_index_assignment(text, secret):
    out = exq.redact(text)
    assert secret not in out
    assert MASK in out


def test_php_array_index_keeps_non_secret_values():
    out = exq.redact("$db['default']['hostname'] = 'db.local';\n$db['default']['password'] = 'Hidden77';")
    assert "$db['default']['hostname'] = 'db.local';" in out
    assert "Hidden77" not in out


@pytest.mark.parametrize("text, expected", [
    ("$db['password'] = 'my secret pass';", "$db['password'] = '" + MASK + "';"),
    ('$db["password"] = "two words";', '$db["password"] = "' + MASK + '";'),
    ("define('DB_PASSWORD', 'correct horse battery');", "define('DB_PASSWORD', '" + MASK + "');"),
    ("'password' => 'with space',", "'password' => '" + MASK + "',"),
    ('{"password": "json with spaces"}', '{"password": "' + MASK + '"}'),
    ('DB_PASSWORD="quoted env value"', 'DB_PASSWORD="' + MASK + '"'),
])
def test_masks_whole_quoted_value_with_spaces(text, expected):
    assert exq.redact(text) == expected


def test_quoted_value_does_not_swallow_next_field():
    out = exq.redact("{\"password\": \"a b\", \"user\": \"app\"}")
    assert "a b" not in out
    assert '"user": "app"' in out


def test_empty_quoted_password_is_left_as_is():
    assert exq.redact("$db['password'] = '';") == "$db['password'] = '';"


def test_masks_json_values():
    out = exq.redact('{"user": "app", "password": "json-secret-1", "token": "tok_abcdef0123"}')
    assert "json-secret-1" not in out
    assert "tok_abcdef0123" not in out
    assert '"user": "app"' in out


def test_masks_xml_elements():
    out = exq.redact("<config><user>app</user><password>xml-secret</password><token attr='1'>t0k3n</token></config>")
    assert "xml-secret" not in out
    assert "t0k3n" not in out
    assert "<user>app</user>" in out


def test_masks_htpasswd_hashes():
    text = "admin:$apr1$Wq9r8pZb$Gk2uZ5mXbLwq1yF0Hn7aU/\nbob:$2y$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUV0123456789"
    out = exq.redact(text)
    assert "Gk2uZ5mXbLwq1yF0Hn7aU" not in out
    assert "abcdefghijklmnopqrstuv" not in out
    assert out.splitlines() == ["admin:" + MASK, "bob:" + MASK]


def test_masks_private_key_body():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretmaterial\n-----END RSA PRIVATE KEY-----"
    out = exq.redact(text)
    assert "secretmaterial" not in out
    assert out.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert "-----END" in out


def test_masks_dotnet_connection_string_and_machinekey():
    text = ('<add name="db" connectionString="Server=sql;User Id=app;Password=ConnPass123;" />\n'
            '<machineKey validationKey="A1B2C3D4E5F60718293A4B5C" decryptionKey="FFEEDDCCBBAA99887766" />')
    out = exq.redact(text)
    assert "ConnPass123" not in out
    assert "A1B2C3D4E5F60718293A4B5C" not in out
    assert "FFEEDDCCBBAA99887766" not in out


def test_plain_text_is_unchanged():
    text = "<html><title>Welcome</title><p>Nothing sensitive here.</p></html>"
    assert exq.redact(text) == text


def test_evidence_snippet_is_redacted():
    body = "DB_USER=app\nDB_PASSWORD=leaky-value-42\n"
    r = {"status": 200, "ctype": "text/plain; charset=utf-8", "data": body.encode(), "body": body, "headers": {}}
    ev = exq.evidence("https://example.test/.env", r)
    assert ev["status"] == 200 and ev["ctype"] == "text/plain" and ev["size"] == len(body)
    assert "leaky-value-42" not in ev["snippet"]
    assert "DB_USER=app" in ev["snippet"]


def test_webconfig_rating_by_content():
    rules_only = '<configuration><system.webServer><rewrite><rules/></rewrite></system.webServer></configuration>'
    creds = '<connectionStrings><add name="x" connectionString="Server=a;Password=b1;" /></connectionStrings>'
    mkey = '<machineKey validationKey="0123456789ABCDEF0123" decryptionKey="0123456789ABCDEF" />'
    assert exq.webconfig_rating(rules_only)[0] == "NISKIE"
    assert exq.webconfig_rating(creds)[0] == "WYSOKIE"
    assert exq.webconfig_rating(mkey)[0] == "KRYTYCZNE"


@pytest.mark.parametrize("cut", list(";,) }<"))
def test_punctuation_does_not_expose_a_suffix(cut):
    text = "DB_PASSWORD=first" + cut + "second\nDB_USER=app"
    assert exq.redact(text) == "DB_PASSWORD=" + MASK + "\nDB_USER=app"


def test_escaped_quotes_and_adjacent_values():
    assert exq.redact('{"password":1234,"user":"app"}') == '{"password":' + MASK + ',"user":"app"}'
    assert exq.redact(r'{"password": "begin\"end", "user": "app"}') == '{"password": "' + MASK + '", "user": "app"}'
    assert exq.redact(r"pwd='begin\'end'") == "pwd='" + MASK + "'"


@pytest.mark.parametrize("name", ["APP_KEY", "JWT_KEY", "ENCRYPTION_KEY", "DATABASE_URL", "REDIS_URL",
                                  "MONGO_URI", "SENTRY_DSN", "SOMETHING_CUSTOM"])
def test_other_settings_are_private(name):
    assert "private-value" not in exq.redact(name + "=private-value")


def test_git_remote_userinfo_is_redacted():
    text = '[remote "origin"]\nurl = https://example:private-value@example.com/project'
    assert "private-value" not in exq.redact(text)
    assert "private-value" in exq.redact(text, False)


@pytest.mark.parametrize("text", [
    "-----BEGIN PRIVATE KEY-----\n" + "PRIVATE_DATA\n" * 20 + "-----END PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVATE_DATA",
    '{"password":"' + "PRIVATE_DATA" * 100 + '"}',
    '{"password":"PRIVATE_DATA',
])
def test_mask_before_truncating(text):
    r = dict(body=text, data=text.encode(), ctype="text/plain", status=200)
    assert "PRIVATE_DATA" not in exq.evidence("https://example.com/a", r)["snippet"]
    assert "PRIVATE_DATA" in exq.evidence("https://example.com/a", r, mask=False)["snippet"]


def test_client_code_keeps_no_secret_context():
    token = "Ab7cDe9fGh2iJk4l" * 5
    body = 'api_key = "' + token + '";\n-----BEGIN PRIVATE KEY-----\nPRIVATE_DATA'
    findings, _, _ = exq.scan_client_code("https://example.com", body)
    assert {f["sev"] for f in findings} == {"WYSOKIE", "KRYTYCZNE"}
    assert token[:8] not in str(findings) and "PRIVATE_DATA" not in str(findings)
    plain, _, _ = exq.scan_client_code("https://example.com", body, mask=False)
    assert token[:8] in str(plain)


@pytest.mark.parametrize("mask", [True, False])
def test_nuclei_callback_masks_arbitrary_extractor_values(tmp_path, mask):
    import json
    from pathlib import Path
    import netaudit_external as ext
    host = {"ip": "192.0.2.1", "hostname": "example.com",
            "ports": [{"port": 80, "proto": "tcp", "name": "http", "scripts": {}}]}
    [(_, cmd, parse)] = ext.plan_nuclei({"example": host}, str(tmp_path), "nuclei", mask=mask)
    file = Path(cmd[cmd.index("-o") + 1])
    record = {"template-id": "test", "matched-at": "http://example.com:80/page?key=sensitive",
              "extracted-results": ["unknown-data", "api_key=private-value"]}
    file.write_text(json.dumps(record))
    [finding] = parse()
    assert "nuclei:test" in finding["detail"]
    assert "page" in finding["detail"]
    for secret in ["unknown-data", "private-value", "sensitive"]:
        assert (secret in finding["detail"]) != mask


@pytest.mark.parametrize("text", [
    "custom_setting=example-value", 'customSetting: "example-value"',
    '{"customSetting":"example-value","user":"app"}',
    '<add key="CompanySetting" value="example-value" />',
    "https://user:pass@example-value@example.com/project",
])
def test_unknown_configuration_values_and_url_userinfo(text):
    assert "example-value" not in exq.redact(text)
    assert exq.redact(text, False) == text


@pytest.mark.parametrize("text", [
    "<password><![CDATA[private-value]]></password>",
    "<password><![CDATA[private-value",
    "<setting><value>private-value</value></setting>",
    'CUSTOM="first"private-value\nDB_USER=app',
    "CUSTOM=''private-value\nDB_USER=app",
    '{"tokens":["private-value","other"],"user":"app"}',
    '{"tokens":[\n"private-value"',
])
def test_multiline_and_adjacent_values(text):
    out = exq.redact(text)
    assert "private-value" not in out
    assert MASK in out
    if "app" in text:
        assert "app" in out


def test_nested_json_and_public_url_stay_readable():
    text = '{"database":{"password":"secret","user":"app"},"token":"other"}'
    assert exq.redact(text) == text.replace("secret", MASK).replace("other", MASK)
    assert exq.redact("https://x:pass@example.com:8443/path") == f"https://{MASK}@example.com:8443/path"
