# Copyright (c) 2016-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
#
import email
import hashlib
import imaplib
import re
import json
import shlex
import socket
import ssl
import time
from collections.abc import Generator, Iterator
from dataclasses import dataclass
from datetime import datetime, UTC
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from pathlib import Path

from pydantic import Field as PydanticField, ValidationError, field_validator

from dateutil import tz
from imapclient import imap_utf7
from parse import parse
from logging import DEBUG, Filter, LogRecord, getLogger as get_standard_logger

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.app import App
from soar_sdk.asset import AssetField, BaseAsset, FieldCategory
from soar_sdk.auth import AuthorizationCodeFlow
from soar_sdk.auth.client import (
    SOARAssetOAuthClient,
    AuthorizationRequiredError,
    TokenRefreshError,
)
from soar_sdk.auth.models import OAuthConfig
from soar_sdk.exceptions import ActionFailure
from soar_sdk.exceptions import PollingError
from soar_sdk.extras.email import EmailProcessor, ProcessEmailContext
from soar_sdk.extras.email.email_data import EmailData, extract_email_data
from soar_sdk.extras.email.utils import decode_uni_string, get_file_contains
from soar_sdk.logging import getLogger
from soar_sdk.models.artifact import Artifact
from soar_sdk.models.container import Container
from soar_sdk.models.finding import (
    Finding,
    FindingAttachment,
    FindingEmail,
    FindingEmailReporter,
)
from soar_sdk.params import (
    MakeRequestParams,
    OnESPollParams,
    OnPollParams,
    Param,
    Params,
)
from soar_sdk.shims.phantom.vault import PhantomVault
from soar_sdk.webhooks.models import WebhookRequest, WebhookResponse

from .imap_consts import (
    IMAP_CONNECTED_TO_SERVER,
    IMAP_ERROR_CONNECTING_TO_SERVER,
    IMAP_ERROR_CONNECTIVITY_TEST,
    IMAP_ERROR_LISTING_FOLDERS,
    IMAP_ERROR_LOGGING_IN_TO_SERVER,
    IMAP_ERROR_SELECTING_FOLDER,
    IMAP_FETCH_ID_FAILED,
    IMAP_FETCH_ID_FAILED_RESULT,
    IMAP_GENERAL_ERROR_MESSAGE,
    IMAP_GOT_LIST_FOLDERS,
    IMAP_LOGGED_IN,
    IMAP_SELECTED_FOLDER,
    IMAP_SUCCESS_CONNECTIVITY_TEST,
)

IMAP_APP_ID = "69a0cc22-227b-4ecf-bf9d-443cabe870a0"

logger = getLogger()


class _EmailParserLogFilter(Filter):
    """Keep released SDK parser debug events without echoing message data."""

    def filter(self, record: LogRecord) -> bool:
        source = record.pathname.replace("\\", "/")
        parser_event = record.levelno == DEBUG and source.endswith(
            (
                "/soar_sdk/extras/email/utils.py",
                "/soar_sdk/extras/email/email_data.py",
            )
        )
        http_event = (
            record.name == "httpx2"
            and isinstance(record.msg, str)
            and record.msg.startswith("HTTP Request:")
        )
        if parser_event or http_event:
            args = record.args
            record.msg = (
                "SDK email parser debug event; message details omitted"
                if parser_event
                else "HTTP request completed; URL omitted"
            )
            record.args = ()
            if http_event and isinstance(args, tuple) and len(args) >= 4:
                method, status = args[0], args[3]
                if (
                    isinstance(method, str)
                    and method
                    in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
                    and type(status) is int
                    and 100 <= status <= 599
                ):
                    record.msg = "%s request returned HTTP %s; URL omitted"
                    record.args = (method, status)
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


logger.addFilter(_EmailParserLogFilter())
get_standard_logger("httpx2").addFilter(_EmailParserLogFilter())


def _email_failure_reason(error: Exception) -> str:
    """Describe a failure using only allowlisted metadata, never exception text."""
    kind = type(error).__name__
    status = next(
        (
            value
            for value in (
                getattr(error, "status_code", None),
                getattr(getattr(error, "response", None), "status_code", None),
                getattr(getattr(error, "resp", None), "status", None),
            )
            if type(value) is int and 100 <= value <= 599
        ),
        None,
    )
    if status is None:
        # Graph wraps HTTP failures in ActionFailure. Read only its fixed status
        # prefix; never include the response body or remainder of the message.
        match = re.match(
            r"(?:API Error|Error|Empty response with status) ([1-5][0-9]{2})(?::|$)",
            str(error),
        )
        if match:
            status = int(match[1])
    if status is not None:
        reason = {
            400: "invalid_request",
            401: "authentication",
            403: "permission_denied",
            404: "not_found",
            410: "gone",
            413: "payload_too_large",
            422: "invalid_data",
            429: "rate_limited",
        }.get(status, "service_unavailable" if status >= 500 else "http_error")
        return f"HTTP {status} {reason} ({kind})"
    if isinstance(error, ValidationError):
        issue = error.errors(
            include_input=False, include_context=False, include_url=False
        )[0]
        field = next(iter(issue["loc"]), "payload")
        if field not in {
            "rule_title",
            "email",
            "attachments",
            "headers",
            "urls",
            "raw_email_link",
            "file_name",
            "data",
            "severity",
            "urgency",
            "finding_source",
            "security_domain",
        }:
            field = "payload"
        rule = issue["type"]
        if rule not in {
            "missing",
            "string_type",
            "string_too_long",
            "string_too_short",
            "int_parsing",
            "bool_parsing",
            "url_parsing",
            "list_type",
            "dict_type",
            "value_error",
            "bytes_type",
            "literal_error",
            "extra_forbidden",
        }:
            rule = "invalid_value"
        return f"validation field={field} rule={rule}"
    if kind in {
        "TimeoutError",
        "Timeout",
        "ReadTimeout",
        "ConnectTimeout",
        "WriteTimeout",
        "PoolTimeout",
    }:
        reason = "timeout"
    elif kind in {"SSLError", "SSLCertVerificationError", "CertificateError"}:
        reason = "tls_error"
    elif isinstance(error, ConnectionError) or kind in {
        "ConnectError",
        "gaierror",
        "IMAP4.abort",
        "abort",
    }:
        reason = "connection_failed"
    elif isinstance(error, UnicodeError) or type(error).__module__ == "binascii":
        reason = "invalid_encoding"
    elif kind == "JSONDecodeError":
        reason = "invalid_json"
    elif isinstance(error, (ValueError, TypeError)):
        reason = "invalid_data"
    else:
        reason = "processing_failed"
    return f"{reason} ({kind})"


_EML_CONTENT_TYPES = {"message/rfc822"}
_READ_ONLY_HTTP_METHODS = {"GET", "HEAD", "OPTIONS"}
_READ_ONLY_IMAP_COMMANDS = {
    "CAPABILITY",
    "EXAMINE",
    "FETCH",
    "ID",
    "LIST",
    "LSUB",
    "NAMESPACE",
    "NOOP",
    "SEARCH",
    "SORT",
    "STATUS",
    "THREAD",
    "UID",
}
_READ_ONLY_UID_COMMANDS = {"FETCH", "SEARCH", "SORT", "THREAD"}
_SOAR_CA_BUNDLE = Path("/opt/phantom/etc/cacerts.pem")
_MAX_IMAP_UID = 4_294_967_295
_MAX_EMAIL_PROCESSING_ATTEMPTS = 3


def _create_ssl_context(verify_server_cert: bool) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if verify_server_cert:
        if _SOAR_CA_BUNDLE.is_file():
            context.load_verify_locations(cafile=str(_SOAR_CA_BUNDLE))
        return context

    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _validate_imap_uid(value: str | int) -> str:
    uid = str(value)
    if not uid.isascii() or not uid.isdecimal() or uid.startswith("0"):
        raise ValueError("Email ID must be a positive integer")
    numeric_uid = int(uid)
    if not 0 < numeric_uid <= _MAX_IMAP_UID:
        raise ValueError("Email ID must be between 1 and 4294967295")
    return uid


def _validate_mailbox(folder: str) -> str:
    if "\r" in folder or "\n" in folder:
        raise ValueError("Folder must not contain line breaks")
    return folder


def _quote_mailbox(folder: str) -> str:
    encoded = imap_utf7.encode(_validate_mailbox(folder)).decode()
    escaped = encoded.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _email_ids_for_poll(
    new_email_ids: list[int],
    retry_counts: dict[str, int],
    manner: str,
) -> list[int]:
    """Combine newly selected UIDs with every pending retry UID."""
    email_ids = set(new_email_ids)
    email_ids.update(int(email_id) for email_id in retry_counts)
    return sorted(email_ids, reverse=manner == "latest first")


def _next_email_poll_state(
    current_high_water: int,
    new_email_ids: list[int],
    failed_ids: list[int],
    retry_counts: dict[str, int],
) -> tuple[int, dict[str, int], list[int]]:
    """Advance the high-water mark and independently retain bounded retries."""
    updated_counts: dict[str, int] = {}
    exhausted_ids: list[int] = []

    for email_id in sorted(set(failed_ids)):
        attempts = int(retry_counts.get(str(email_id), 0)) + 1
        if attempts < _MAX_EMAIL_PROCESSING_ATTEMPTS:
            updated_counts[str(email_id)] = attempts
        else:
            exhausted_ids.append(email_id)

    high_water = int(current_high_water)
    if new_email_ids:
        high_water = max(high_water, max(new_email_ids) + 1)
    return high_water, updated_counts, exhausted_ids


@dataclass
class ParsedEmail:
    container: Container
    artifacts: list[Artifact]
    files: list[dict]
    processor: EmailProcessor

    def cleanup(self) -> None:
        self.processor._del_tmp_dirs()


def _build_vault_artifact(
    vault: PhantomVault, file_data: dict, container_id: int
) -> Artifact:
    file_path = str(file_data["file_path"])
    file_name = str(file_data.get("file_name") or Path(file_path).name)
    vault_id = vault.add_attachment(
        container_id=container_id,
        file_location=file_path,
        file_name=file_name,
        metadata={},
    )

    cef = dict(file_data.get("meta_info") or {})
    cef.update(
        {
            "fileName": file_name,
            "vaultId": vault_id,
            "cs6": vault_id,
            "cs6Label": "Vault ID",
        }
    )
    try:
        vault_info = vault.get_attachment(vault_id=vault_id, download_file=False)
        metadata = (vault_info[0].get("metadata") or {}) if vault_info else {}
        for source, target in (
            ("sha256", "fileHashSha256"),
            ("sha1", "fileHashSha1"),
            ("md5", "fileHashMd5"),
        ):
            if metadata.get(source):
                cef[target] = metadata[source]
    except Exception as e:
        logger.warning("Could not load vault hashes for %s: %s", file_name, e)

    contains = get_file_contains(file_path)
    source_data_identifier = hashlib.sha256(
        json.dumps(cef, sort_keys=True, default=str).encode()
    ).hexdigest()
    return Artifact(
        name="Vault Artifact",
        container_id=container_id,
        cef=cef,
        cef_types={"vaultId": contains, "cs6": contains} if contains else None,
        source_data_identifier=source_data_identifier,
        run_automation=False,
    )


def _is_forwarded_email_attachment(filename: str, content_type: str | None) -> bool:
    lower = filename.lower()
    if lower.endswith((".eml", ".msg")):
        return True
    return content_type is not None and content_type.lower() in _EML_CONTENT_TYPES


def _parse_attached_email(content: bytes, email_id: str) -> EmailData | None:
    """Parse an attached .eml or .msg file into EmailData."""
    return extract_email_data(content, email_id, include_attachment_content=True)


def _extract_address(header_value: str | None) -> str | None:
    """Extract a single clean email address from a header value."""
    if not header_value:
        return None
    _, addr = parseaddr(header_value)
    return addr or None


def _extract_addresses(header_value: str | None) -> str | list[str] | None:
    """Extract email address(es) from a header value.

    Returns a single string for one address, a list for multiple, or None.
    """
    if not header_value:
        return None
    pairs = getaddresses([header_value])
    addrs = [addr for _, addr in pairs if addr]
    if not addrs:
        return None
    if len(addrs) == 1:
        return addrs[0]
    return addrs


def _build_reporter(outer: EmailData, email_id: str) -> FindingEmailReporter | None:
    """Build a FindingEmailReporter from the outer/wrapper email."""
    from_addr = _extract_address(outer.headers.from_address)
    if not from_addr:
        return None

    data: dict = {"from": from_addr}

    to = _extract_addresses(outer.headers.to)
    if to:
        data["to"] = to
    cc = _extract_addresses(outer.headers.cc)
    if cc:
        data["cc"] = cc
    bcc = _extract_addresses(outer.headers.bcc)
    if bcc:
        data["bcc"] = bcc
    if outer.headers.subject:
        data["subject"] = outer.headers.subject
    if outer.headers.message_id:
        data["message_id"] = outer.headers.message_id
    data["id"] = str(email_id)

    outer_body = outer.body.plain_text or outer.body.html or ""
    if outer_body:
        data["body"] = outer_body

    if outer.headers.date:
        data["date"] = outer.headers.date

    return FindingEmailReporter(**data)


def _find_forwarded_attachment(
    outer_data: EmailData, raw_email: str
) -> tuple[bytes, str, int | None, list[tuple[bytes, str]]] | None:
    """Find a forwarded .eml/.msg attachment in the email.

    Checks both parsed attachments and raw MIME parts (for message/rfc822
    parts that the SDK parser does not extract as attachments).
    """
    # The SDK skips message/rfc822 MIME parts during attachment extraction,
    # so collect every attached embedded message from the raw MIME tree.
    raw_forwarded_attachments: list[tuple[bytes, str]] = []
    mail = email.message_from_string(raw_email)
    for part in mail.walk():
        if (
            part.get_content_type() == "message/rfc822"
            and part.get_content_disposition() == "attachment"
        ):
            payload = part.get_payload()
            if isinstance(payload, list) and payload:
                filename = part.get_filename() or "forwarded.eml"
                raw_forwarded_attachments.extend(
                    (inner_msg.as_bytes(), filename) for inner_msg in payload
                )

    for index, att in enumerate(outer_data.attachments):
        if att.content and _is_forwarded_email_attachment(
            att.filename, att.content_type
        ):
            return (
                att.content,
                att.filename,
                index,
                raw_forwarded_attachments,
            )

    if raw_forwarded_attachments:
        content, filename = raw_forwarded_attachments[0]
        return content, filename, None, raw_forwarded_attachments[1:]
    return None


def _build_finding_from_email(
    email_id: str, raw_email: str, outer_data: EmailData
) -> Finding:
    """Build a Finding from an email, detecting forwarded-as-attachment phishing reports."""
    forwarded = _find_forwarded_attachment(outer_data, raw_email)

    if forwarded:
        (
            content,
            filename,
            selected_outer_attachment_index,
            unselected_raw_attachments,
        ) = forwarded
        inner_data = _parse_attached_email(content, email_id)
        if inner_data:
            return _build_forwarded_finding(
                email_id,
                raw_email,
                content,
                filename,
                outer_data,
                inner_data,
                selected_outer_attachment_index,
                unselected_raw_attachments,
            )
        logger.warning(
            "Forwarded email attachment could not be parsed; using outer email",
        )

    return _build_direct_finding(email_id, raw_email, outer_data)


def _decode_imap_response(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, tuple):
        return [_decode_imap_response(item) for item in value]
    if isinstance(value, list):
        return [_decode_imap_response(item) for item in value]
    if isinstance(value, dict):
        return {
            str(_decode_imap_response(key)): _decode_imap_response(val)
            for key, val in value.items()
        }
    return value


def _split_imap_args(field_name: str, raw_value: str) -> list[str]:
    try:
        return shlex.split(raw_value, posix=False)
    except ValueError as e:
        raise ActionFailure(f"Invalid {field_name}: {e}") from e


def _coerce_imap_arg(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"

    arg = str(value)
    if arg == "":
        return '""'
    return arg


def _coerce_imap_literal(value) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(value).encode("utf-8")


def _parse_make_request_args(
    field_name: str, raw_value: str | None
) -> list[str | None]:
    if not raw_value:
        return []

    try:
        value = json.loads(raw_value)
    except json.JSONDecodeError:
        return _split_imap_args(field_name, raw_value)

    if isinstance(value, list):
        return [_coerce_imap_arg(item) for item in value]

    if isinstance(value, dict):
        args = value.get("args")
        if args is None:
            if value:
                raise ActionFailure(
                    f"Invalid {field_name}: JSON object must contain an 'args' list"
                )
            return []
        if not isinstance(args, list):
            raise ActionFailure(f"Invalid {field_name}: args must be a JSON list")
        return [_coerce_imap_arg(item) for item in args]

    return [_coerce_imap_arg(value)]


def _parse_make_request_body(
    raw_value: str | None,
) -> tuple[list[str | None], bytes | None]:
    if not raw_value:
        return [], None

    try:
        value = json.loads(raw_value)
    except json.JSONDecodeError:
        return _split_imap_args("body", raw_value), None

    if isinstance(value, dict):
        if "args" not in value and "literal" not in value:
            if value:
                raise ActionFailure(
                    "Invalid body: JSON object must contain an 'args' list or "
                    "a 'literal' value"
                )
            return [], None
        args = value.get("args")
        if args is None:
            args = []
        if not isinstance(args, list):
            raise ActionFailure("Invalid body: args must be a JSON list")
        return [_coerce_imap_arg(item) for item in args], _coerce_imap_literal(
            value.get("literal")
        )

    if isinstance(value, list):
        return [_coerce_imap_arg(item) for item in value], None

    return [_coerce_imap_arg(value)], None


def _validate_unused_headers(raw_headers: str | None) -> None:
    if not raw_headers:
        return

    try:
        headers = json.loads(raw_headers)
    except json.JSONDecodeError as e:
        raise ActionFailure(f"Invalid JSON headers: {raw_headers}") from e

    if headers:
        raise ActionFailure("headers is not supported for IMAP make request")


def _parse_make_request_endpoint(endpoint: str) -> tuple[str, list[str | None]]:
    if endpoint.startswith(("http://", "https://")):
        raise ActionFailure(
            f"Invalid endpoint: {endpoint}. Use an IMAP command, not a URL."
        )

    parts = _split_imap_args("endpoint", endpoint)
    if not parts:
        raise ActionFailure("Invalid endpoint: IMAP command is required")

    return parts[0].upper(), parts[1:]


def _is_read_only_imap_command(command: str, args: list[str | None]) -> bool:
    if command == "UID":
        return bool(args) and str(args[0]).strip('"').upper() in _READ_ONLY_UID_COMMANDS
    return command in _READ_ONLY_IMAP_COMMANDS


def _imap_response_name(command: str, args: list[str | None]) -> str:
    if command == "UID" and args:
        uid_command = str(args[0]).strip('"').upper()
        if uid_command in {"SEARCH", "SORT", "THREAD"}:
            return uid_command
        return "FETCH"
    return command


def _imap_status_code(status: str) -> int:
    status = status.upper()
    if status == "OK":
        return 200
    if status in {"NO", "BAD"}:
        return 400
    if status == "BYE":
        return 503
    return 500


def _format_utc_date(date_str: str | None) -> str:
    """Parse an email date header and return a UTC formatted string."""
    if not date_str:
        return "unknown date"
    try:
        dt = parsedate_to_datetime(date_str).astimezone(UTC)
        return dt.strftime("(%Y-%m-%d %H:%M UTC)")
    except Exception:
        return date_str


def _build_forwarded_title(outer_data: EmailData, inner_data: EmailData) -> str:
    """Build the rule_title for a forwarded-as-attachment (.eml/.msg) finding."""
    reporter = _extract_address(outer_data.headers.from_address) or "Unknown sender"
    original_sender = (
        _extract_address(inner_data.headers.from_address) or "Unknown sender"
    )
    subject = inner_data.headers.subject

    if subject:
        title = f"{reporter} reported email from {original_sender} - {subject}"
    else:
        date_str = _format_utc_date(inner_data.headers.date)
        title = (
            f"{reporter} reported email from {original_sender} - No subject {date_str}"
        )

    return title[:200]


def _build_forwarded_finding(
    email_id: str,
    outer_raw: str,
    inner_raw: bytes,
    inner_filename: str,
    outer_data: EmailData,
    inner_data: EmailData,
    selected_outer_attachment_index: int | None = None,
    unselected_raw_attachments: list[tuple[bytes, str]] | None = None,
) -> Finding:
    """Build a Finding that keeps the untrusted outer message authoritative."""
    body_text = outer_data.body.plain_text or outer_data.body.html or ""
    email_headers = {k: v for k, v in outer_data.to_dict()["headers"].items() if v}

    attachments: list[FindingAttachment] = [
        FindingAttachment(
            file_name=inner_filename,
            data=inner_raw,
            is_raw_email=True,
        ),
        FindingAttachment(
            file_name=f"email_{email_id}.eml",
            data=outer_raw.encode("utf-8"),
            is_raw_email=True,
        ),
    ]
    for att in inner_data.attachments:
        if att.content:
            attachments.append(
                FindingAttachment(
                    file_name=att.filename,
                    data=att.content,
                    is_raw_email=False,
                )
            )

    for index, att in enumerate(outer_data.attachments):
        if att.content and index != selected_outer_attachment_index:
            attachments.append(
                FindingAttachment(
                    file_name=att.filename,
                    data=att.content,
                    is_raw_email=False,
                )
            )

    for content, filename in unselected_raw_attachments or []:
        attachments.append(
            FindingAttachment(
                file_name=filename,
                data=content,
                is_raw_email=True,
            )
        )

    urls = list(dict.fromkeys([*inner_data.urls, *outer_data.urls]))

    return Finding(
        rule_title=_build_direct_title(outer_data),
        email=FindingEmail(
            headers=email_headers or None,
            body=body_text or None,
            urls=urls or None,
            reporter=_build_reporter(outer_data, email_id),
        ),
        attachments=attachments,
    )


def _build_direct_title(email_data: EmailData) -> str:
    """Build the rule_title for a direct (non-attachment-forwarded) finding."""
    sender = _extract_address(email_data.headers.from_address) or "Unknown sender"
    subject = email_data.headers.subject

    if subject:
        title = f"{sender} reported email - {subject}"
    else:
        date_str = _format_utc_date(email_data.headers.date)
        title = f"{sender} reported email - No subject {date_str}"

    return title[:200]


def _build_direct_finding(
    email_id: str, raw_email: str, email_data: EmailData
) -> Finding:
    """Build a Finding from a regular (non-forwarded) email."""
    body_text = email_data.body.plain_text or email_data.body.html or ""
    email_headers = {k: v for k, v in email_data.to_dict()["headers"].items() if v}

    raw_eml = raw_email.encode("utf-8") if isinstance(raw_email, str) else raw_email
    attachments: list[FindingAttachment] = [
        FindingAttachment(
            file_name=f"email_{email_id}.eml",
            data=raw_eml,
            is_raw_email=True,
        )
    ]
    for att in email_data.attachments:
        if att.content:
            attachments.append(
                FindingAttachment(
                    file_name=att.filename,
                    data=att.content,
                    is_raw_email=False,
                )
            )

    return Finding(
        rule_title=_build_direct_title(email_data),
        email=FindingEmail(
            headers=email_headers or None,
            body=body_text or None,
            urls=email_data.urls or None,
        ),
        attachments=attachments,
    )


class Asset(BaseAsset):
    # Connectivity fields
    server: str = AssetField(
        required=True,
        description="Server IP/Hostname",
        category=FieldCategory.CONNECTIVITY,
    )
    auth_type: str = AssetField(
        required=False,
        description="Authentication Mechanism to Use",
        default="Basic",
        value_list=["Basic", "OAuth"],
        category=FieldCategory.CONNECTIVITY,
    )
    username: str = AssetField(
        required=True, description="Username", category=FieldCategory.CONNECTIVITY
    )
    password: str = AssetField(
        required=False,
        description="Password",
        sensitive=True,
        category=FieldCategory.CONNECTIVITY,
    )
    client_id: str = AssetField(
        required=False,
        description="OAuth Client ID",
        category=FieldCategory.CONNECTIVITY,
    )
    client_secret: str = AssetField(
        required=False,
        description="OAuth Client Secret",
        sensitive=True,
        category=FieldCategory.CONNECTIVITY,
    )
    auth_url: str = AssetField(
        required=False,
        description="OAuth Authorization URL",
        default="https://accounts.google.com/o/oauth2/auth",
        category=FieldCategory.CONNECTIVITY,
    )
    token_url: str = AssetField(
        required=False,
        description="OAuth Token URL",
        default="https://oauth2.googleapis.com/token",
        category=FieldCategory.CONNECTIVITY,
    )
    scopes: str = AssetField(
        required=False,
        description="OAuth API Scope (JSON formatted list)",
        default='["https://mail.google.com/"]',
        category=FieldCategory.CONNECTIVITY,
    )
    use_ssl: bool = AssetField(
        required=False,
        description="Use SSL",
        default=True,
        category=FieldCategory.CONNECTIVITY,
    )
    verify_server_cert: bool = AssetField(
        required=False,
        description="Verify IMAP server certificate",
        default=True,
        category=FieldCategory.CONNECTIVITY,
    )
    # Ingestion fields
    folder: str = AssetField(
        required=True,
        description="Folder to ingest mails from (default is inbox)",
        default="inbox",
        category=FieldCategory.INGEST,
    )
    ingest_manner: str = AssetField(
        required=True,
        description="How to ingest",
        default="oldest first",
        value_list=["oldest first", "latest first"],
        category=FieldCategory.INGEST,
    )
    first_run_max_emails: int = AssetField(
        required=True,
        description="Maximum emails to poll first time for schedule and interval polling",
        default=2000,
        category=FieldCategory.INGEST,
    )
    max_emails: int = AssetField(
        required=True,
        description="Maximum emails to poll",
        default=50,
        category=FieldCategory.INGEST,
    )
    extract_attachments: bool = AssetField(
        required=False,
        description="Extract Attachments",
        default=True,
        category=FieldCategory.INGEST,
    )
    extract_urls: bool = AssetField(
        required=False,
        description="Extract URLs",
        default=True,
        category=FieldCategory.INGEST,
    )
    extract_ips: bool = AssetField(
        required=False,
        description="Extract IPs",
        default=True,
        category=FieldCategory.INGEST,
    )
    extract_domains: bool = AssetField(
        required=False,
        description="Extract Domain Names",
        default=True,
        category=FieldCategory.INGEST,
    )
    extract_hashes: bool = AssetField(
        required=False,
        description="Extract Hashes",
        default=True,
        category=FieldCategory.INGEST,
    )
    add_body_to_header_artifacts: bool = AssetField(
        required=False,
        description="Add email body to the Email Artifact",
        default=False,
        category=FieldCategory.INGEST,
    )

    @field_validator("folder")
    @classmethod
    def validate_folder(cls, folder: str) -> str:
        return _validate_mailbox(folder)


app = App(
    name="IMAP v2",
    app_type="email",
    logo="logo_splunk.svg",
    logo_dark="logo_splunk_dark.svg",
    product_vendor="Generic",
    product_name="IMAP v2",
    publisher="Splunk",
    appid="69a0cc22-227b-4ecf-bf9d-443cabe870a0",
    fips_compliant=True,
    asset_cls=Asset,
).enable_webhooks(default_requires_auth=False)


@app.webhook("result")
def handle_oauth_result(request: WebhookRequest[Asset]) -> WebhookResponse:
    query_params = {k: v[0] if v else "" for k, v in request.query.items()}

    if "error" in query_params:
        reason = query_params.get("error_description", "Unknown error")
        return WebhookResponse.text_response(
            content=f"Authorization failed: {reason}",
            status_code=400,
        )

    code = query_params.get("code")
    if not code:
        return WebhookResponse.text_response(
            content="Missing authorization code",
            status_code=400,
        )

    scopes = request.asset.scopes
    if isinstance(scopes, str):
        try:
            scopes = json.loads(scopes)
        except json.JSONDecodeError:
            scopes = [scopes]

    oauth_client = SOARAssetOAuthClient(
        OAuthConfig(
            client_id=request.asset.client_id,
            client_secret=request.asset.client_secret,
            authorization_endpoint=request.asset.auth_url,
            token_endpoint=request.asset.token_url,
            scope=scopes,
        ),
        request.asset.auth_state,
    )
    oauth_client.set_authorization_code(code)

    return WebhookResponse.text_response(
        content="Authorization successful! You can close this window.",
        status_code=200,
    )


class ImapHelper:
    """Helper class to manage IMAP connections and operations"""

    def __init__(self, soar: SOARClient, asset: Asset):
        self.soar = soar
        self.asset = asset
        self._imap_conn = None
        self._uidvalidity: str | None = None
        self._oauth_client = None
        self._folder_name = None
        self._is_hex = False

    def _generate_oauth_string(self, username, access_token):
        """Generates an IMAP OAuth2 authentication string"""
        auth_string = f"user={username}\1auth=Bearer {access_token}\1\1"
        return auth_string

    def _get_oauth_client(self) -> SOARAssetOAuthClient:
        """Get or create the OAuth client using SDK authentication."""
        if self._oauth_client is not None:
            return self._oauth_client

        # Force reload to pick up tokens stored by a different context (webhook/flow).
        # Workaround for SDK _load_state() not using force_reload.
        self.asset.auth_state.get_all(force_reload=True)

        scopes = self.asset.scopes
        if isinstance(scopes, str):
            try:
                scopes = json.loads(scopes)
            except json.JSONDecodeError:
                scopes = [scopes]

        config = OAuthConfig(
            client_id=self.asset.client_id,
            client_secret=self.asset.client_secret,
            authorization_endpoint=self.asset.auth_url,
            token_endpoint=self.asset.token_url,
            scope=scopes,
        )

        self._oauth_client = SOARAssetOAuthClient(
            config=config,
            auth_state=self.asset.auth_state,
        )
        return self._oauth_client

    def _get_oauth_access_token(self, for_es_poll=False) -> str:
        """Get a valid OAuth access token, refreshing if necessary."""
        oauth_client = self._get_oauth_client()
        try:
            token = oauth_client.get_valid_token(auto_refresh=True)
            return token.access_token
        except AuthorizationRequiredError:
            if for_es_poll:
                raise PollingError("authentication") from None
            raise Exception(
                "OAuth authorization required. Please complete the OAuth flow "
                "in the asset configuration."
            ) from None
        except TokenRefreshError as e:
            if for_es_poll:
                raise PollingError("authentication") from None
            raise Exception(f"OAuth token refresh failed: {e}") from None

    def _connect_to_server(
        self,
        first_try=True,
        access_token=None,
        timeout=60,
        read_only=True,
        for_es_poll=False,
        *,
        for_connectivity_test=False,
    ):
        """Connect to the IMAP server"""
        is_oauth = self.asset.auth_type == "OAuth"
        use_ssl = self.asset.use_ssl
        server = self.asset.server
        ssl_context = _create_ssl_context(self.asset.verify_server_cert)

        socket.setdefaulttimeout(timeout)

        try:
            if is_oauth or use_ssl:
                self._imap_conn = imaplib.IMAP4_SSL(server, ssl_context=ssl_context)
            else:
                self._imap_conn = imaplib.IMAP4(server)
                self._imap_conn.starttls(ssl_context=ssl_context)
        except Exception as e:
            raise Exception(
                IMAP_GENERAL_ERROR_MESSAGE.format(IMAP_ERROR_CONNECTING_TO_SERVER, e)
            ) from None

        logger.info(IMAP_CONNECTED_TO_SERVER)

        try:
            if is_oauth:
                if access_token is None:
                    access_token = self._get_oauth_access_token(for_es_poll=for_es_poll)
                auth_string = self._generate_oauth_string(
                    self.asset.username,
                    access_token,
                )
                result, _ = self._imap_conn.authenticate(
                    "XOAUTH2", lambda _: auth_string
                )
            else:
                result, _ = self._imap_conn.login(
                    self.asset.username, self.asset.password
                )
        except PollingError:
            raise
        except AuthorizationRequiredError:
            if for_es_poll:
                raise PollingError("authentication") from None
            raise
        except Exception as e:
            if first_try and is_oauth and "Invalid credentials" in str(e):
                try:
                    oauth_client = self._get_oauth_client()
                    stored_token = oauth_client.get_stored_token()
                    if stored_token and stored_token.refresh_token:
                        oauth_client.refresh_token(stored_token.refresh_token)
                        return self._connect_to_server(
                            first_try=False,
                            timeout=timeout,
                            read_only=read_only,
                            for_es_poll=for_es_poll,
                        )
                except Exception as refresh_error:
                    logger.error(
                        "OAuth token refresh failed: %s",
                        _email_failure_reason(refresh_error),
                    )
            if (
                for_es_poll
                and isinstance(e, imaplib.IMAP4.error)
                and not isinstance(e, imaplib.IMAP4.abort)
            ):
                raise PollingError("authentication") from None
            if (
                for_connectivity_test
                and not is_oauth
                and isinstance(e, imaplib.IMAP4.error)
                and not isinstance(e, imaplib.IMAP4.abort)
            ):
                raise ActionFailure(
                    "IMAP Basic login failed. Check the username and password."
                ) from None
            raise Exception(
                IMAP_GENERAL_ERROR_MESSAGE.format(IMAP_ERROR_LOGGING_IN_TO_SERVER, e)
            ) from None

        if result != "OK":
            if for_es_poll:
                raise PollingError("authentication")
            raise Exception(IMAP_ERROR_LOGGING_IN_TO_SERVER)

        logger.info(IMAP_LOGGED_IN)

        try:
            result, _ = self._imap_conn.list()
        except Exception as e:
            raise Exception(
                IMAP_GENERAL_ERROR_MESSAGE.format(IMAP_ERROR_LISTING_FOLDERS, e)
            ) from e

        logger.info(IMAP_GOT_LIST_FOLDERS)

        self._folder_name = self.asset.folder
        try:
            result, _ = self._imap_conn.select(
                _quote_mailbox(self._folder_name), read_only
            )
        except Exception as e:
            if (
                for_es_poll
                and isinstance(e, imaplib.IMAP4.error)
                and not isinstance(e, imaplib.IMAP4.abort)
            ):
                raise PollingError("mailbox") from None
            raise Exception(
                IMAP_GENERAL_ERROR_MESSAGE.format(
                    IMAP_ERROR_SELECTING_FOLDER.format(folder=self._folder_name), e
                )
            ) from e

        if result != "OK":
            if for_es_poll:
                raise PollingError("mailbox")
            raise Exception(
                IMAP_ERROR_SELECTING_FOLDER.format(folder=self._folder_name)
            )

        logger.info(IMAP_SELECTED_FOLDER.format(folder=self._folder_name))
        if for_es_poll:
            _, values = self._imap_conn.response("UIDVALIDITY")
            if not values or values[0] is None:
                raise PollingError("mailbox")
            try:
                self._uidvalidity = _validate_imap_uid(values[0].decode())
            except (ValueError, UnicodeError):
                raise PollingError("mailbox") from None

    def _get_email_data(self, muuid, folder=None, is_diff=False):
        """Get email data from IMAP server"""
        muuid = _validate_imap_uid(muuid)
        if is_diff and folder:
            try:
                result, data = self._imap_conn.select(_quote_mailbox(folder), True)
            except Exception as e:
                raise Exception(
                    IMAP_GENERAL_ERROR_MESSAGE.format(
                        IMAP_ERROR_SELECTING_FOLDER.format(folder=folder), e
                    )
                ) from e

            if result != "OK":
                raise Exception(IMAP_ERROR_SELECTING_FOLDER.format(folder=folder))

            logger.info(IMAP_SELECTED_FOLDER.format(folder=folder))

        try:
            (result, data) = self._imap_conn.uid(
                "fetch", muuid, "(INTERNALDATE RFC822)"
            )
        except Exception as e:
            raise Exception(IMAP_FETCH_ID_FAILED.format(muuid=muuid, excep=e)) from e

        if result != "OK":
            raise Exception(
                IMAP_FETCH_ID_FAILED_RESULT.format(
                    muuid=muuid, result=result, data=data
                )
            )

        if not data or not isinstance(data, list):
            raise Exception(
                f"Invalid data returned for email ID {muuid}: data is not a list or is empty"
            )

        if data[0] is None:
            raise Exception(f"Email with ID {muuid} not found")

        if not isinstance(data[0], tuple) or len(data[0]) < 2:
            raise Exception(f"Invalid data structure for email ID {muuid}: {data[0]}")

        try:
            email_data = data[0][1].decode("UTF-8")
        except UnicodeDecodeError:
            email_data = data[0][1].decode("latin1")
        data_time_info = data[0][0].decode("UTF-8")

        return email_data, data_time_info

    def _get_email_ids_to_process(self, max_emails, lower_id, manner):
        """Return selected email UIDs and any latest-first overflow."""
        try:
            result, data = self._imap_conn.uid("search", None, f"UID {lower_id!s}:*")
        except Exception as e:
            raise Exception(f"Failed to get email IDs: {e}") from e

        if result != "OK":
            raise Exception(f"Failed to get email IDs. Server response: {data}")

        if not data or not data[0]:
            return [], []

        uids = [int(uid) for uid in data[0].split()]

        if len(uids) == 1 and uids[0] < lower_id:
            return [], []

        uids.sort()
        max_emails = int(max_emails)

        if manner == "latest first":
            return uids[-max_emails:], uids[:-max_emails]
        return uids[:max_emails], []

    def _parse_email(
        self, email_id, email_data, data_time_info, asset, config=None
    ) -> ParsedEmail:
        """Parse an email and retain files until the caller vaults them."""
        epoch = int(time.mktime(datetime.now(tz=UTC).timetuple())) * 1000

        if data_time_info:
            parse_data = parse('{left_ignore}"{dt:tg}"{right_ignore}', data_time_info)

            if parse_data and "dt" in parse_data.named:
                dt = parse_data["dt"]
                dt.replace(tzinfo=tz.tzlocal())
                epoch = int(time.mktime(dt.timetuple())) * 1000

        if config is None:
            config = {
                "extract_attachments": asset.extract_attachments,
                "extract_domains": asset.extract_domains,
                "extract_hashes": asset.extract_hashes,
                "extract_ips": asset.extract_ips,
                "extract_urls": asset.extract_urls,
            }
        else:
            config = dict(config)

        config.setdefault(
            "add_body_to_header_artifacts", asset.add_body_to_header_artifacts
        )

        context = ProcessEmailContext(
            soar=self.soar,
            vault=PhantomVault(self.soar),
            app_id=IMAP_APP_ID,
            folder_name=self._folder_name,
            is_hex=self._is_hex,
            action_name=None,
            app_run_id=None,
        )
        email_processor = EmailProcessor(context, config)

        ret_val, message, results = email_processor._int_process_email(
            email_data, str(email_id), epoch
        )

        if not ret_val or not results or not results[0].get("container"):
            email_processor._del_tmp_dirs()
            raise ActionFailure(f"Failed to process email {email_id}: {message}")

        result = results[0]
        return ParsedEmail(
            container=Container(**result["container"]),
            artifacts=[
                Artifact(**artifact_dict)
                for artifact_dict in result.get("artifacts", [])
                if artifact_dict
            ],
            files=list(result.get("files", [])),
            processor=email_processor,
        )


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    """Test connectivity to IMAP server"""
    if asset.auth_type == "Basic" and not asset.password:
        raise ActionFailure("Password is required for Basic authentication.")

    access_token = None
    if asset.auth_type == "OAuth":
        redirect_uri = app.get_webhook_url("result")
        logger.info(f"OAuth Redirect URI: {redirect_uri}")

        scopes = asset.scopes
        if isinstance(scopes, str):
            try:
                scopes = json.loads(scopes)
            except json.JSONDecodeError:
                scopes = [scopes]

        flow = AuthorizationCodeFlow(
            asset.auth_state,
            str(soar.get_asset_id()),
            client_id=asset.client_id,
            client_secret=asset.client_secret,
            authorization_endpoint=asset.auth_url,
            token_endpoint=asset.token_url,
            redirect_uri=redirect_uri,
            scope=scopes,
            extra_auth_params={
                "access_type": "offline",
                "prompt": "consent",
            },
        )

        auth_url = flow.get_authorization_url()
        logger.info(
            "Please connect to the following URL from a different tab "
            "to continue the connectivity process"
        )
        logger.info(auth_url)

        token = flow.wait_for_authorization()
        access_token = token.access_token

        # Re-persist the token. The SDK's fetch_token_with_authorization_code
        # overwrites the stored token with stale state when clearing the session.
        oauth_client = SOARAssetOAuthClient(
            OAuthConfig(
                client_id=asset.client_id,
                client_secret=asset.client_secret,
                authorization_endpoint=asset.auth_url,
                token_endpoint=asset.token_url,
                scope=scopes,
            ),
            asset.auth_state,
        )
        oauth_client._store_token(token)

        logger.info("OAuth authorization completed successfully")

    helper = ImapHelper(soar, asset)
    try:
        helper._connect_to_server(access_token=access_token, for_connectivity_test=True)
        soar.set_message(IMAP_SUCCESS_CONNECTIVITY_TEST)
        logger.info(IMAP_SUCCESS_CONNECTIVITY_TEST)
    except ActionFailure:
        raise
    except Exception as e:
        error_msg = f"{IMAP_ERROR_CONNECTIVITY_TEST}: {e!s}"
        soar.set_message(error_msg)
        logger.error(error_msg)
        raise


@app.on_poll()
def on_poll(
    params: OnPollParams, soar: SOARClient, asset: Asset
) -> Iterator[Container | Artifact]:
    """Poll for new emails and ingest as containers/artifacts"""
    helper = ImapHelper(soar, asset)
    helper._connect_to_server()

    state = asset.ingest_state
    is_poll_now = params.is_manual_poll()

    if is_poll_now:
        lower_id = 1
        max_emails = (
            params.container_count if params.container_count > 0 else asset.max_emails
        )
    else:
        is_first_run = state.get("first_run", True)
        lower_id = state.get("next_muid", 1)
        max_emails = asset.first_run_max_emails if is_first_run else asset.max_emails

    pending_key = "pending_email_uids"
    pending_ids = [int(email_id) for email_id in state.get(pending_key, [])]
    if not is_poll_now and asset.ingest_manner == "latest first" and pending_ids:
        new_email_ids = pending_ids[-max_emails:]
        remaining_ids = pending_ids[:-max_emails]
        if remaining_ids:
            state[pending_key] = remaining_ids
        else:
            state.pop(pending_key, None)
    else:
        new_email_ids, overflow_ids = helper._get_email_ids_to_process(
            max_emails, lower_id, asset.ingest_manner
        )
        if not is_poll_now and overflow_ids:
            state[pending_key] = overflow_ids
    email_ids = (
        new_email_ids
        if is_poll_now
        else _email_ids_for_poll(
            new_email_ids,
            state.get("failed_muid_retries", {}),
            asset.ingest_manner,
        )
    )

    if not email_ids:
        logger.info("No new emails to ingest")
        return

    failed_ids: list[int] = []
    for email_id in email_ids:
        try:
            email_data, data_time_info = helper._get_email_data(email_id)
            parsed = helper._parse_email(email_id, email_data, data_time_info, asset)
            try:
                yield parsed.container
                if parsed.container.container_id is None:
                    raise ActionFailure(f"Container was not saved for email {email_id}")
                yield from parsed.artifacts
                for file_data in parsed.files:
                    yield _build_vault_artifact(
                        PhantomVault(soar),
                        file_data,
                        int(parsed.container.container_id),
                    )
            finally:
                parsed.cleanup()

        except Exception as e:
            logger.error(f"Error processing email {email_id}: {e}")
            failed_ids.append(int(email_id))
            continue

    if email_ids and not is_poll_now:
        high_water, retry_counts, exhausted_ids = _next_email_poll_state(
            lower_id,
            new_email_ids,
            failed_ids,
            state.get("failed_muid_retries", {}),
        )
        state["next_muid"] = high_water
        state["failed_muid_retries"] = retry_counts
        state["first_run"] = False
        if failed_ids:
            retryable_ids = sorted(set(failed_ids) - set(exhausted_ids))
            message = f"Email processing failed for UIDs {sorted(failed_ids)}."
            if retryable_ids:
                message += f" Retrying UIDs {retryable_ids} on the next poll."
            if exhausted_ids:
                message += (
                    f" Skipping UIDs {sorted(exhausted_ids)} after "
                    f"{_MAX_EMAIL_PROCESSING_ATTEMPTS} failed attempts."
                )
            soar.set_message(message)


@app.on_es_poll()
def on_es_poll(
    params: OnESPollParams, soar: SOARClient, asset: Asset
) -> Generator[Finding, int | None]:
    """Poll for new emails and create ES findings for each email."""
    helper = ImapHelper(soar, asset)
    helper._connect_to_server(for_es_poll=True)

    state = asset.ingest_state
    is_poll_now = params.is_manual_poll()
    folder = "INBOX" if asset.folder.upper() == "INBOX" else asset.folder
    identity_scope = [asset.server.lower(), asset.username, folder, helper._uidvalidity]
    mailbox_scope = json.dumps(identity_scope)
    previous_scope = state.get("es_mailbox_scope")
    mailbox_changed = previous_scope is not None and mailbox_scope != previous_scope
    if mailbox_changed and not is_poll_now:
        # UIDs and their checkpoint only apply to the selected mailbox generation.
        for field in (
            "es_next_muid",
            "es_pending_email_uids",
            "es_failed_muid_retries",
        ):
            state.pop(field, None)
    if not is_poll_now and helper._uidvalidity is not None:
        state["es_mailbox_scope"] = mailbox_scope
    lower_id = 1 if mailbox_changed else state.get("es_next_muid", 1)

    if is_poll_now:
        max_emails = (
            params.container_count if params.container_count > 0 else asset.max_emails
        )
    else:
        max_emails = asset.max_emails

    pending_key = "es_pending_email_uids"
    pending_ids = [int(email_id) for email_id in state.get(pending_key, [])]
    if not is_poll_now and asset.ingest_manner == "latest first" and pending_ids:
        new_email_ids = pending_ids[-max_emails:]
        remaining_ids = pending_ids[:-max_emails]
        if remaining_ids:
            state[pending_key] = remaining_ids
        else:
            state.pop(pending_key, None)
    else:
        new_email_ids, overflow_ids = helper._get_email_ids_to_process(
            max_emails, lower_id, asset.ingest_manner
        )
        if not is_poll_now and overflow_ids:
            state[pending_key] = overflow_ids
    email_ids = (
        new_email_ids
        if is_poll_now
        else _email_ids_for_poll(
            new_email_ids,
            state.get("es_failed_muid_retries", {}),
            asset.ingest_manner,
        )
    )

    if not email_ids:
        logger.info("No new emails to ingest for ES")
        return

    failed_ids: list[int] = []
    processed_ids: set[int] = set()
    retry_counts = state.get("es_failed_muid_retries", {})
    pending_ids = list(state.get(pending_key, []))
    for email_id in email_ids:
        finding = None
        stage = "fetch"
        try:
            raw_email, _data_time_info = helper._get_email_data(email_id)
            stage = "parse"
            outer_data = extract_email_data(
                raw_email, str(email_id), include_attachment_content=True
            )
            stage = "build"
            finding = _build_finding_from_email(str(email_id), raw_email, outer_data)
        except Exception as error:
            logger.warning(
                "Skipping ES email UID %s at %s: %s",
                email_id,
                stage,
                _email_failure_reason(error),
            )
            failed_ids.append(int(email_id))

        if not is_poll_now:
            processed_ids.add(int(email_id))
            high_water, updated_retries, _ = _next_email_poll_state(
                lower_id,
                [uid for uid in new_email_ids if uid in processed_ids],
                [],
                retry_counts,
            )
            # Preserve legacy retry IDs that have not been attempted in this batch.
            updated_retries.update(
                {
                    uid: attempts
                    for uid, attempts in retry_counts.items()
                    if int(uid) not in processed_ids
                }
            )
            state["es_next_muid"] = high_water
            state["es_failed_muid_retries"] = updated_retries
            if asset.ingest_manner == "latest first":
                pending = sorted(
                    set(pending_ids) | (set(new_email_ids) - processed_ids)
                )
                if pending:
                    state[pending_key] = pending
                else:
                    state.pop(pending_key, None)

        # Stage the cursor before yielding so the SDK can checkpoint each batch.
        if finding is not None:
            if helper._uidvalidity is not None:
                finding.source_record_id = json.dumps([*identity_scope, int(email_id)])
            yield finding

    if failed_ids:
        soar.set_message(
            f"Skipped {len(failed_ids)} email(s) after processing failures."
        )


class ImapMakeRequestParams(MakeRequestParams):
    http_method: str = Param(
        description=(
            "The HTTP method for Universal API compatibility. GET, HEAD, and "
            "OPTIONS allow read-only IMAP commands; POST, PUT, PATCH, and "
            "DELETE allow write-capable IMAP commands."
        ),
        required=True,
        value_list=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
    )
    endpoint: str = Param(
        description=(
            "IMAP command to run, with optional arguments. Examples: 'NOOP', "
            "'CAPABILITY', 'LIST \"\" \"*\"', or 'UID SEARCH ALL'."
        ),
        required=True,
    )
    headers: str = Param(
        description="Not used for IMAP requests. Providing headers will fail the action.",
        required=False,
    )
    query_parameters: str = Param(
        description=(
            "Optional additional IMAP command arguments as a JSON list, an object "
            "with an 'args' list, or a shell-style argument string."
        ),
        required=False,
    )
    body: str = Param(
        description=(
            "Optional additional IMAP command arguments as a JSON list, an object "
            "with an 'args' list, a shell-style argument string, or an object with "
            "a 'literal' value for IMAP literal data."
        ),
        required=False,
    )
    verify_ssl: bool | None = Param(
        description=(
            "Not used for IMAP requests; SSL usage is controlled by the asset's "
            "Use SSL setting."
        ),
        required=False,
        default=None,
    )


class ImapMakeRequestOutput(ActionOutput):
    status_code: int = OutputField(example_values=[200])
    response_body: str = OutputField(example_values=['{"status": "OK", "data": []}'])

    @classmethod
    def from_imap_response(
        cls,
        status: str,
        data: list | tuple | dict,
        untagged_responses: dict | None = None,
    ) -> "ImapMakeRequestOutput":
        response_body = {
            "status": status,
            "data": _decode_imap_response(data),
        }
        if untagged_responses:
            response_body["untagged_responses"] = _decode_imap_response(
                untagged_responses
            )

        return cls(
            status_code=_imap_status_code(status),
            response_body=json.dumps(response_body),
        )


@app.make_request()
def make_request(
    params: ImapMakeRequestParams, soar: SOARClient, asset: Asset
) -> ImapMakeRequestOutput:
    _validate_unused_headers(params.headers)

    command, args = _parse_make_request_endpoint(params.endpoint)
    args.extend(_parse_make_request_args("query_parameters", params.query_parameters))
    body_args, literal = _parse_make_request_body(params.body)
    args.extend(body_args)

    method = params.http_method.upper()
    read_only_request = method in _READ_ONLY_HTTP_METHODS
    read_only_command = _is_read_only_imap_command(command, args)

    if read_only_request and not read_only_command:
        raise ActionFailure(
            f"IMAP command '{command}' can modify mailbox state. Use POST, PUT, "
            "PATCH, or DELETE for write-capable commands."
        )

    if not read_only_request and read_only_command:
        raise ActionFailure(
            f"IMAP command '{command}' is read-only. Use GET, HEAD, or OPTIONS "
            "for read-only commands."
        )

    timeout = params.timeout if params.timeout is not None else 60
    if timeout <= 0:
        raise ActionFailure("timeout must be greater than zero")

    helper = ImapHelper(soar, asset)
    try:
        helper._connect_to_server(timeout=timeout, read_only=read_only_request)
    except Exception as e:
        raise ActionFailure(f"Request failed: {e}") from e

    if command not in imaplib.Commands:
        imaplib.Commands[command] = ("AUTH", "SELECTED")

    try:
        helper._imap_conn.untagged_responses = {}
        if literal is not None:
            helper._imap_conn.literal = literal
        status, data = helper._imap_conn._simple_command(command, *args)
    except imaplib.IMAP4.error as e:
        return ImapMakeRequestOutput.from_imap_response("BAD", [str(e)])
    except Exception as e:
        raise ActionFailure(f"Request failed: {e}") from e

    response_name = _imap_response_name(command, args)
    if response_name in helper._imap_conn.untagged_responses:
        status, data = helper._imap_conn._untagged_response(status, data, response_name)

    return ImapMakeRequestOutput.from_imap_response(
        status,
        data,
        helper._imap_conn.untagged_responses,
    )


class GetEmailSummary(ActionOutput):
    """Summary output for get_email action"""

    container_id: int | None = None


class GetEmailParams(Params):
    id: str = Param(
        description="Message ID to get",
        required=False,
        primary=True,
        cef_types=["imap email id"],
        default="",
    )
    container_id: int | None = Param(
        description=(
            "Container ID to get email data from. This lookup uses the connector "
            "automation account and can read any container available to that account; "
            "it does not apply the initiating user's label or ownership scope."
        ),
        required=False,
        primary=True,
        cef_types=["phantom container id"],
        default=None,
    )
    folder: str = Param(
        description="Folder name of email to get(used when id is given as input)",
        required=False,
        default="",
    )
    ingest_email: bool = Param(
        description="Create container and artifacts", required=False, default=False
    )

    @field_validator("id")
    @classmethod
    def validate_id(cls, email_id: str) -> str:
        return _validate_imap_uid(email_id) if email_id else email_id

    @field_validator("folder")
    @classmethod
    def validate_folder(cls, folder: str) -> str:
        return _validate_mailbox(folder)


class GetEmailOutput(ActionOutput):
    # Make all fields optional since not all emails have all headers
    message: str | None = None
    container_id: int | None = None
    ARC_Authentication_Results: str | None = PydanticField(
        None, alias="ARC-Authentication-Results"
    )
    ARC_Message_Signature: str | None = PydanticField(
        None, alias="ARC-Message-Signature"
    )
    ARC_Seal: str | None = PydanticField(None, alias="ARC-Seal")
    Accept_Language: str | None = PydanticField(
        None, example_values=["en-US"], alias="Accept-Language"
    )
    Authentication_Results: str | None = PydanticField(
        None, alias="Authentication-Results"
    )
    CC: str | None = PydanticField(None, example_values=["User <test@xyz.com>"])
    Content_Language: str | None = PydanticField(
        None, example_values=["en-US"], alias="Content-Language"
    )
    Content_Transfer_Encoding: str | None = PydanticField(
        None, example_values=["quoted-printable"], alias="Content-Transfer-Encoding"
    )
    Content_Type: str | None = PydanticField(
        None,
        example_values=[
            'multipart/alternative; boundary="00000000000082bcbd056d5b9c37"'
        ],
        alias="Content-Type",
    )
    DKIM_Signature: str | None = PydanticField(None, alias="DKIM-Signature")
    Date: str | None = PydanticField(
        None, example_values=["Tue, 29 May 2018 17:31:58 +0000"]
    )
    Delivered_To: str | None = PydanticField(
        None, example_values=["test.user@hello.com"], alias="Delivered-To"
    )
    FCC: str | None = PydanticField(None, example_values=["test://user@19.2.4.2/Sent"])
    Feedback_ID: str | None = PydanticField(None, alias="Feedback-ID")
    From: str | None = PydanticField(
        None, example_values=["The Test Team <test-noreply@hello.test.com>"]
    )
    In_Reply_To: str | None = PydanticField(None, alias="In-Reply-To")
    MIME_Version: str | None = PydanticField(
        None, example_values=["1.0"], alias="MIME-Version"
    )
    Message_ID: str | None = PydanticField(
        None,
        example_values=[
            "<88f9844d75d4b351.1527615118220.110312844.20155287.en.630c09e415f69497@test.com>"
        ],
        alias="Message-ID",
    )
    Received: str | None = PydanticField(None)
    Received_SPF: str | None = PydanticField(None, alias="Received-SPF")
    References: str | None = PydanticField(None)
    Reply_To: str | None = PydanticField(
        None,
        example_values=["The Test Team <test-noreply@hello.test.com>"],
        alias="Reply-To",
    )
    Return_Path: str | None = PydanticField(
        None, cef_types=["email"], alias="Return-Path"
    )
    Subject: str | None = PydanticField(None, example_values=["Test Email Subject"])
    Thread_Index: str | None = PydanticField(
        None, example_values=["AdZLNWgVDiTd5bCtTtyx3vkNcc0vtQ=="], alias="Thread-Index"
    )
    Thread_Topic: str | None = PydanticField(
        None, example_values=["beep for 4.9!"], alias="Thread-Topic"
    )
    To: str | None = PydanticField(None, example_values=["test.user@hello.com"])
    User_Agent: str | None = PydanticField(None, alias="User-Agent")
    X_Account_Key: str | None = PydanticField(
        None, example_values=["account7"], alias="X-Account-Key"
    )
    X_Gm_Message_State: str | None = PydanticField(None, alias="X-Gm-Message-State")
    X_Google_DKIM_Signature: str | None = PydanticField(
        None, alias="X-Google-DKIM-Signature"
    )
    X_Google_Id: str | None = PydanticField(
        None, example_values=["194824"], alias="X-Google-Id"
    )
    X_Google_Smtp_Source: str | None = PydanticField(None, alias="X-Google-Smtp-Source")
    X_Identity_Key: str | None = PydanticField(
        None, example_values=["id1"], alias="X-Identity-Key"
    )
    X_MS_Exchange_Organization_AuthAs: str | None = PydanticField(
        None, example_values=["Internal"], alias="X-MS-Exchange-Organization-AuthAs"
    )
    X_MS_Exchange_Organization_AuthMechanism: str | None = PydanticField(
        None, example_values=["04"], alias="X-MS-Exchange-Organization-AuthMechanism"
    )
    X_MS_Exchange_Organization_AuthSource: str | None = PydanticField(
        None,
        example_values=["test1.test.com"],
        alias="X-MS-Exchange-Organization-AuthSource",
    )
    X_MS_Exchange_Organization_SCL: str | None = PydanticField(
        None, example_values=["-1"], alias="X-MS-Exchange-Organization-SCL"
    )
    X_MS_Has_Attach: str | None = PydanticField(None, alias="X-MS-Has-Attach")
    X_MS_TNEF_Correlator: str | None = PydanticField(None, alias="X-MS-TNEF-Correlator")
    X_Mozilla_Draft_Info: str | None = PydanticField(None, alias="X-Mozilla-Draft-Info")
    X_Received: str | None = PydanticField(None, alias="X-Received")


@app.action(
    description="Get an email from the server or container",
    action_type="investigate",
    read_only=False,
    verbose='Every container that is created by the IMAP app has the following values:<ul><li>The container ID, that is generated by the Phantom platform.</li><li>The Source ID that the app equates to the email ID along with the hash of the folder name on the remote server</li><li>The raw_email data in the container\'s data field is set to the RFC822 format of the email.</li></ul>This action parses email data and if specified, creates containers and artifacts. The email data to parse is either extracted from the remote server if an email <b>id</b> is specified along with its folder name or from a Phantom container if the <b>container_id</b> is specified. Container lookup uses the connector automation account and can read any container available to that account; it does not apply the initiating user\'s label or ownership scope. The folder parameter is used only when the email id is specified in the input. If the folder is not mentioned, it takes the folder name from the asset configuration parameter. If the folder name is not specified as an input of the \\"get email\\" action or in asset configuration parameters, \\"inbox\\" is taken as its value.<br>If both parameters are specified, the action will use the <b>container_id</b>.<br>Do note that any containers and artifacts created will use the label configured in the asset.',
)
def get_email(params: GetEmailParams, soar: SOARClient, asset: Asset) -> GetEmailOutput:
    """Get an email from the server or container"""
    if not params.id and not params.container_id:
        raise ValueError("Please specify either id or container_id to get the email")

    helper = ImapHelper(soar, asset)

    if params.id:
        helper._connect_to_server()
        folder = params.folder if params.folder else asset.folder
        email_data, _data_time_info = helper._get_email_data(
            params.id, folder, is_diff=True
        )

        folder_encoded = folder.encode()
        folder_hash = hashlib.sha256(folder_encoded)
        folder_hex = folder_hash.hexdigest()

        helper._is_hex = True
        helper._folder_name = folder_hex

        mail = email.message_from_string(email_data)

        mail_header_dict = {}
        headers = mail.__dict__.get("_headers", [])
        for header in headers:
            try:
                mail_header_dict[header[0]] = str(make_header(decode_header(header[1])))
            except Exception:
                mail_header_dict[header[0]] = decode_uni_string(header[1], header[1])

        data_time_info = _data_time_info
        if data_time_info is None:
            header_date = mail_header_dict.get("Date")
            if header_date is not None:
                data_time_info = f'ignore_left "{header_date}" ignore_right'

        container_id = None
        if params.ingest_email:
            config = {
                "extract_attachments": True,
                "extract_domains": True,
                "extract_hashes": True,
                "extract_ips": True,
                "extract_urls": True,
            }

            parsed = helper._parse_email(
                params.id, email_data, data_time_info, asset, config=config
            )
            try:
                ret_val, message, container_id = app.actions_manager.save_container(
                    parsed.container.to_dict()
                )
                if not ret_val or not container_id:
                    raise ActionFailure(f"Failed to save email container: {message}")

                artifacts_to_save = []
                for artifact in parsed.artifacts:
                    artifact.container_id = container_id
                    artifacts_to_save.append(artifact.to_dict())
                vault = PhantomVault(soar)
                for file_data in parsed.files:
                    artifacts_to_save.append(
                        _build_vault_artifact(
                            vault, file_data, int(container_id)
                        ).to_dict()
                    )
                if artifacts_to_save:
                    app.actions_manager.save_artifacts(artifacts_to_save)
            finally:
                parsed.cleanup()

            message = f"Email ingested with container ID: {container_id}"
            soar.set_summary(GetEmailSummary(container_id=container_id))
        else:
            message = "Email not ingested."

        soar.set_message(message)

        ret_val = {"message": message}
        if container_id:
            ret_val["container_id"] = container_id
        ret_val.update(mail_header_dict)

        return GetEmailOutput(**ret_val)

    if params.container_id:
        container = soar.get(f"/rest/container/{params.container_id}").json()
        if not isinstance(container, dict) or not container:
            raise ValueError(f"Container with ID {params.container_id} not found")

        ret_val = {}

        if container.get("data"):
            email_data = container["data"]
            if isinstance(email_data, dict):
                ret_val.update(email_data)

        return GetEmailOutput(**ret_val)

    raise ValueError("Please specify either id or container_id to get the email")


if __name__ == "__main__":
    app.cli()
