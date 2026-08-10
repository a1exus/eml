from eml.config import Config, load_config


def test_load_config_reads_values(tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text('from_name = "Alexus"\nfrom_email = "alexus@gmail.com"\n')
    config = load_config(config_path)
    assert config == Config(from_name="Alexus", from_email="alexus@gmail.com")


def test_load_config_missing_file_returns_defaults(tmp_path):
    config = load_config(tmp_path / "does-not-exist.toml")
    assert config == Config(from_name=None, from_email=None)


def test_load_config_partial_file(tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text('from_email = "alexus@gmail.com"\n')
    config = load_config(config_path)
    assert config == Config(from_name=None, from_email="alexus@gmail.com")
