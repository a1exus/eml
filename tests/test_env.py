from eml.env import read_env_value


def test_reads_matching_key(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text("EML_MAIL_ACCOUNT=BIZ\nOTHER=value\n")
    assert read_env_value("EML_MAIL_ACCOUNT", env_path) == "BIZ"


def test_returns_none_for_missing_key(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text("OTHER=value\n")
    assert read_env_value("EML_MAIL_ACCOUNT", env_path) is None


def test_returns_none_when_file_missing(tmp_path):
    assert read_env_value("EML_MAIL_ACCOUNT", tmp_path / "does-not-exist.env") is None


def test_ignores_comments_and_blank_lines(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text("# comment\n\nEML_MAIL_ACCOUNT=BIZ\n")
    assert read_env_value("EML_MAIL_ACCOUNT", env_path) == "BIZ"


def test_strips_surrounding_quotes(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text('EML_MAIL_ACCOUNT="BIZ"\n')
    assert read_env_value("EML_MAIL_ACCOUNT", env_path) == "BIZ"
