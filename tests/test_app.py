# Copyright (c) 2016-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.

from email.message import EmailMessage
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError
from soar_sdk.extras.email.email_data import (
    EmailAttachment,
    EmailBody,
    EmailData,
    EmailHeaders,
)

from src import app as imap_app


def _asset(**overrides):
    values = {
        "auth_type": "Basic",
        "use_ssl": False,
        "server": "mail.example.com",
        "username": "user",
        "password": None,
        "folder": "INBOX",
        "verify_server_cert": True,
        "extract_attachments": True,
        "extract_urls": True,
        "extract_ips": True,
        "extract_domains": True,
        "extract_hashes": True,
        "add_body_to_header_artifacts": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.mark.parametrize(
    ("password_config", "expected_message"),
    [
        pytest.param(
            {},
            "Password is required for Basic authentication.",
            id="missing-password",
        ),
        pytest.param(
            {"password": ""},
            "Password is required for Basic authentication.",
            id="blank-password",
        ),
        pytest.param(
            {"password": "test-password"},  # pragma: allowlist secret
            "IMAP Basic login failed. Check the username and password.",
            id="rejected-login",
        ),
    ],
)
def test_basic_connectivity_reports_expected_failures(
    mocker, password_config, expected_message
):
    asset = imap_app.Asset(
        server="mail.example.com", username="test-user", use_ssl=True, **password_config
    )
    app = imap_app.app
    mocker.patch.object(app, "_asset", asset, create=True)
    add_result = mocker.patch.object(app.actions_manager, "add_result")
    add_exception = mocker.patch.object(app.actions_manager, "add_exception")
    connect = mocker.patch.object(imap_app.imaplib, "IMAP4_SSL")
    mocker.patch.object(imap_app.socket, "setdefaulttimeout")
    login = connect.return_value.login
    login.side_effect = imap_app.imaplib.IMAP4.error("Rejected test-password")

    assert not app.get_actions()["test_connectivity"]()

    result = add_result.call_args.args[0]
    assert not result.get_status()
    assert result.get_message().endswith(expected_message)
    assert "test-password" not in result.get_message()
    add_exception.assert_not_called()
    if asset.password:
        login.assert_called_once_with(asset.username, asset.password)
    else:
        connect.assert_not_called()


def test_starttls_failure_prevents_login(mocker):
    connection = MagicMock()
    connection.starttls.side_effect = imap_app.imaplib.IMAP4.error("TLS not supported")
    mocker.patch.object(imap_app.imaplib, "IMAP4", return_value=connection)

    helper = imap_app.ImapHelper(MagicMock(), _asset())

    with pytest.raises(Exception, match="Error connecting to server"):
        helper._connect_to_server()

    connection.login.assert_not_called()


def test_ssl_connection_uses_validating_context(mocker):
    context = MagicMock()
    mocker.patch.object(imap_app, "_create_ssl_context", return_value=context)
    ssl_connection = mocker.patch.object(imap_app.imaplib, "IMAP4_SSL")
    connection = ssl_connection.return_value
    connection.login.return_value = ("OK", [])
    connection.list.return_value = ("OK", [])
    connection.select.return_value = ("OK", [])

    helper = imap_app.ImapHelper(MagicMock(), _asset(use_ssl=True))
    helper._connect_to_server()

    ssl_connection.assert_called_once_with("mail.example.com", ssl_context=context)


@pytest.mark.parametrize(
    "value",
    [
        "1\r\nA001 DELETE INBOX",
        "0",
        "01",
        "-1",
        "4294967296",
        "\uff11\uff12",
    ],
)
def test_invalid_email_id_is_rejected(value):
    with pytest.raises(ValueError, match="Email ID"):
        imap_app._validate_imap_uid(value)


@pytest.mark.parametrize("value", ["1", 1, "4294967295"])
def test_valid_email_id_is_preserved(value):
    assert imap_app._validate_imap_uid(value) == str(value)


def test_mailbox_name_is_quoted_and_line_breaks_are_rejected():
    assert imap_app._quote_mailbox('folder "name"') == '"folder \\"name\\""'
    assert imap_app._quote_mailbox("folder\\name") == '"folder\\\\name"'

    with pytest.raises(ValueError, match="line breaks"):
        imap_app._quote_mailbox("INBOX\r\nA001 DELETE INBOX")


def test_get_email_params_reject_invalid_imap_values():
    with pytest.raises(ValidationError, match="Email ID"):
        imap_app.GetEmailParams(id="1\r\nA001 DELETE INBOX")

    with pytest.raises(ValidationError, match="line breaks"):
        imap_app.GetEmailParams(folder="INBOX\r\nA001 DELETE INBOX")


def test_asset_rejects_mailbox_line_breaks():
    with pytest.raises(ValidationError, match="line breaks"):
        imap_app.Asset(
            server="mail.example.com",
            username="user",
            folder="INBOX\r\nA001 DELETE INBOX",
        )


def test_get_email_is_not_read_only():
    assert imap_app.get_email.meta.read_only is False


@pytest.mark.parametrize("with_explicit_config", [False, True])
@pytest.mark.parametrize("add_body_to_header_artifacts", [False, True])
def test_parse_email_obeys_body_asset_setting(
    with_explicit_config, add_body_to_header_artifacts
):
    body = "UNIQUE_BODY_REPRO_38515"
    email_data = (
        "From: sender@example.com\r\n"
        "To: recipient@example.com\r\n"
        "Subject: body extraction regression\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n{body}"
    )
    asset = _asset(add_body_to_header_artifacts=add_body_to_header_artifacts)
    helper = imap_app.ImapHelper(MagicMock(), asset)
    helper._folder_name = "INBOX"
    config = None
    if with_explicit_config:
        # get email supplies an explicit extraction config of its own.
        config = {
            "extract_attachments": True,
            "extract_domains": True,
            "extract_hashes": True,
            "extract_ips": True,
            "extract_urls": True,
        }

    parsed = helper._parse_email("1", email_data, None, asset, config=config)
    try:
        email_artifact = next(
            artifact
            for artifact in parsed.artifacts
            if artifact.name == "Email Artifact"
        )
        if add_body_to_header_artifacts:
            assert email_artifact.cef["bodyPart1"] == body
        else:
            assert "bodyPart1" not in email_artifact.cef
    finally:
        parsed.cleanup()


def test_oldest_first_retry_does_not_reselect_later_successes():
    first_batch = imap_app._email_ids_for_poll([10, 11, 12], {}, "oldest first")
    high_water, retry_counts, exhausted = imap_app._next_email_poll_state(
        10, first_batch, [10], {}
    )
    assert (high_water, retry_counts, exhausted) == (13, {"10": 1}, [])

    next_batch = imap_app._email_ids_for_poll([13], retry_counts, "oldest first")
    assert next_batch == [10, 13]
    assert 11 not in next_batch
    assert 12 not in next_batch


def test_latest_first_includes_pending_retry_beyond_new_email_limit():
    new_email_ids = [106, 107, 108, 109, 110]

    email_ids = imap_app._email_ids_for_poll(new_email_ids, {"10": 1}, "latest first")
    assert email_ids == [110, 109, 108, 107, 106, 10]


def test_latest_first_returns_overflow_for_later_poll_windows():
    helper = imap_app.ImapHelper(MagicMock(), _asset())
    helper._imap_conn = MagicMock()
    helper._imap_conn.uid.return_value = (
        "OK",
        [b"101 102 103 104 105 106"],
    )

    selected, overflow = helper._get_email_ids_to_process(2, 101, "latest first")

    assert selected == [105, 106]
    assert overflow == [101, 102, 103, 104]


def test_oldest_first_leaves_overflow_discoverable_by_high_water():
    helper = imap_app.ImapHelper(MagicMock(), _asset())
    helper._imap_conn = MagicMock()
    helper._imap_conn.uid.return_value = (
        "OK",
        [b"101 102 103 104"],
    )

    selected, overflow = helper._get_email_ids_to_process(2, 101, "oldest first")

    assert selected == [101, 102]
    assert overflow == []
    assert imap_app._next_email_poll_state(101, selected, [], {})[0] == 103


def test_successful_retry_is_removed_without_moving_high_water_backward():
    assert imap_app._next_email_poll_state(111, [], [], {"10": 1}) == (
        111,
        {},
        [],
    )


def test_exhausted_retry_is_removed_without_moving_high_water_backward():
    assert imap_app._next_email_poll_state(111, [], [10], {"10": 2}) == (
        111,
        {},
        [10],
    )


@pytest.mark.parametrize("value", ["1/artifacts", "\uff11"])
def test_invalid_container_id_is_rejected_by_sdk_params(value):
    with pytest.raises(ValidationError):
        imap_app.GetEmailParams(container_id=value)


def test_forwarded_finding_preserves_outer_evidence():
    outer = EmailData(
        raw_email="From: reporter@example.com\r\n\r\nouter",
        headers=EmailHeaders(
            from_address="reporter@example.com",
            subject="Outer report subject",
        ),
        body=EmailBody(plain_text="outer"),
        urls=["https://outer.example/phish"],
        attachments=[
            EmailAttachment(
                filename="payload.bin",
                content_type="application/octet-stream",
                content=b"payload",
            )
        ],
    )
    inner = EmailData(
        raw_email="From: sender@example.com\r\n\r\ninner",
        headers=EmailHeaders(
            from_address="sender@example.com",
            subject="Inner decoy subject",
        ),
        body=EmailBody(plain_text="inner"),
        urls=["https://inner.example/message"],
    )

    finding = imap_app._build_forwarded_finding(
        "42",
        outer.raw_email,
        inner.raw_email.encode(),
        "forwarded.eml",
        outer,
        inner,
    )

    assert finding.email.urls == [
        "https://inner.example/message",
        "https://outer.example/phish",
    ]
    assert {attachment.file_name for attachment in finding.attachments} == {
        "forwarded.eml",
        "email_42.eml",
        "payload.bin",
    }
    assert finding.email.body == "outer"
    assert finding.email.headers["subject"] == "Outer report subject"
    assert "Outer report subject" in finding.rule_title
    assert "Inner decoy subject" not in finding.rule_title


def test_forwarded_finding_preserves_other_forwarded_and_same_name_attachments():
    selected = EmailAttachment(
        filename="forwarded.eml",
        content_type="message/rfc822",
        content=b"selected",
    )
    same_name = EmailAttachment(
        filename="forwarded.eml",
        content_type="message/rfc822",
        content=b"different",
    )
    other_forwarded = EmailAttachment(
        filename="other.msg",
        content_type="application/vnd.ms-outlook",
        content=b"other",
    )
    outer = EmailData(
        raw_email="From: reporter@example.com\r\n\r\nouter",
        headers=EmailHeaders(from_address="reporter@example.com"),
        body=EmailBody(plain_text="outer"),
        attachments=[selected, same_name, other_forwarded],
    )
    inner = EmailData(
        raw_email="From: sender@example.com\r\n\r\ninner",
        headers=EmailHeaders(from_address="sender@example.com"),
        body=EmailBody(plain_text="inner"),
    )

    finding = imap_app._build_forwarded_finding(
        "42",
        outer.raw_email,
        selected.content,
        selected.filename,
        outer,
        inner,
        selected_outer_attachment_index=0,
    )

    payloads = [attachment.data for attachment in finding.attachments]
    assert payloads.count(b"selected") == 1
    assert b"different" in payloads
    assert b"other" in payloads


def test_inline_rfc822_part_does_not_reclassify_outer_email():
    outer = EmailData(
        raw_email="",
        headers=EmailHeaders(from_address="sender@example.com"),
        body=EmailBody(plain_text="outer"),
    )
    raw_email = """MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=BOUNDARY

--BOUNDARY
Content-Type: message/rfc822

From: decoy@example.com
Subject: Decoy

benign
--BOUNDARY--
"""

    assert imap_app._find_forwarded_attachment(outer, raw_email) is None


def test_multiple_raw_rfc822_attachments_are_preserved_discretely():
    outer_message = EmailMessage()
    outer_message["From"] = "reporter@example.com"
    outer_message["Subject"] = "Outer report"
    outer_message.set_content("outer")

    for filename, subject in (
        ("first.eml", "First attached message"),
        ("second.eml", "Second attached message"),
    ):
        inner_message = EmailMessage()
        inner_message["From"] = "sender@example.com"
        inner_message["Subject"] = subject
        inner_message.set_content("inner")
        outer_message.add_attachment(inner_message, filename=filename)

    raw_email = outer_message.as_string()
    outer_data = imap_app.extract_email_data(
        raw_email,
        "42",
        include_attachment_content=True,
    )

    finding = imap_app._build_finding_from_email("42", raw_email, outer_data)

    raw_attachment_names = [
        attachment.file_name
        for attachment in finding.attachments
        if attachment.is_raw_email
    ]
    assert raw_attachment_names == ["first.eml", "email_42.eml", "second.eml"]


def test_build_vault_artifact_adds_hashes(tmp_path):
    attachment = tmp_path / "payload.bin"
    attachment.write_bytes(b"payload")
    vault = MagicMock()
    vault.add_attachment.return_value = "vault-id"
    vault.get_attachment.return_value = [
        {
            "metadata": {
                "sha256": "sha256-value",
                "sha1": "sha1-value",
                "md5": "md5-value",
            }
        }
    ]

    artifact = imap_app._build_vault_artifact(
        vault,
        {"file_name": "payload.bin", "file_path": str(attachment)},
        123,
    )

    vault.add_attachment.assert_called_once_with(
        container_id=123,
        file_location=str(attachment),
        file_name="payload.bin",
        metadata={},
    )
    assert artifact.cef["vaultId"] == "vault-id"
    assert artifact.cef["fileHashSha256"] == "sha256-value"


@pytest.mark.parametrize(
    "failure", ["login_error", "login_rejected", "mailbox_error", "mailbox_rejected"]
)
def test_es_poll_setup_errors_have_safe_authentication_or_mailbox_code(mocker, failure):
    private = "private-password private-user private-mailbox private-server-response"
    connection = MagicMock()
    connection.login.return_value = ("OK", [])
    connection.list.return_value = ("OK", [])
    connection.select.return_value = ("OK", [])
    reason = "authentication" if failure.startswith("login") else "mailbox"
    operation = connection.login if reason == "authentication" else connection.select
    if failure.endswith("error"):
        operation.side_effect = imap_app.imaplib.IMAP4.error(private)
    else:
        operation.return_value = ("NO", [private.encode()])
    mocker.patch.object(imap_app.imaplib, "IMAP4_SSL", return_value=connection)
    helper = imap_app.ImapHelper(MagicMock(), _asset(use_ssl=True))

    with pytest.raises(imap_app.PollingError) as caught:
        helper._connect_to_server(for_es_poll=True)

    assert caught.value.polling_error_code == reason
    assert private not in str(caught.value)
    assert ("credentials" if reason == "authentication" else "mailbox") in str(
        caught.value
    )


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("network timeout"),
        imap_app.imaplib.IMAP4.abort("connection closed"),
    ],
)
def test_es_poll_network_failure_is_not_reported_as_bad_credentials(mocker, error):
    connection = MagicMock()
    connection.login.side_effect = error
    mocker.patch.object(imap_app.imaplib, "IMAP4_SSL", return_value=connection)
    helper = imap_app.ImapHelper(MagicMock(), _asset(use_ssl=True))
    with pytest.raises(Exception, match="Error logging") as caught:
        helper._connect_to_server(for_es_poll=True)
    assert not hasattr(caught.value, "polling_error_code")
