from eml.mail_state import MailState


def test_no_state_file_returns_empty_set(tmp_path):
    state = MailState(tmp_path / "mail_state.json")
    assert state.processed_ids("BIZ", "Junk") == set()


def test_mark_processed_then_processed_ids_includes_it(tmp_path):
    state = MailState(tmp_path / "mail_state.json")
    state.mark_processed("BIZ", "Junk", "683588")
    assert state.processed_ids("BIZ", "Junk") == {"683588"}


def test_state_persists_across_instances(tmp_path):
    path = tmp_path / "mail_state.json"
    MailState(path).mark_processed("BIZ", "Junk", "683588")
    reopened = MailState(path)
    assert reopened.processed_ids("BIZ", "Junk") == {"683588"}


def test_different_account_mbox_keys_are_isolated(tmp_path):
    path = tmp_path / "mail_state.json"
    state = MailState(path)
    state.mark_processed("BIZ", "Junk", "683588")
    state.mark_processed("BIZ", "INBOX", "683574")
    assert state.processed_ids("BIZ", "Junk") == {"683588"}
    assert state.processed_ids("BIZ", "INBOX") == {"683574"}


def test_marking_same_id_twice_is_idempotent(tmp_path):
    state = MailState(tmp_path / "mail_state.json")
    state.mark_processed("BIZ", "Junk", "683588")
    state.mark_processed("BIZ", "Junk", "683588")
    assert state.processed_ids("BIZ", "Junk") == {"683588"}


def test_corrupt_state_file_is_treated_as_empty(tmp_path):
    path = tmp_path / "mail_state.json"
    path.write_text("{not valid json")
    state = MailState(path)
    assert state.processed_ids("BIZ", "Junk") == set()
