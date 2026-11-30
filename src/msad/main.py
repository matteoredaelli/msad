#!/usr/bin/env python3

# msad - Active Directory tool
# Copyright (C) 2025 - matteo.redaelli@gmail.com
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>

from __future__ import annotations

import base64
import datetime
import functools
import getpass
import json
import logging
import os
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any

import ldap3
import typer

import msad
from msad.config import DEFAULT_CONFIG_PATH, SAMPLE_CONFIG, DomainConfig, load_domain_config
from msad.connection import connect
from msad.exceptions import MsadError
from msad.types import LdapEntries

logging.basicConfig(level=os.environ.get("LOGLEVEL", "INFO"))

app = typer.Typer()


class OutFormat(StrEnum):
    """Output serialization formats for CLI commands."""

    jsonl = "jsonl"  # one JSON object per line (JSON Lines / NDJSON)
    json = "json"  # a single JSON array
    csv = "csv"  # tab-separated, list values joined with "|"


def _handle_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    """Map MsadError to a clean typer exit code instead of a traceback."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except MsadError as exc:
            logging.error(str(exc))
            raise typer.Exit(code=1) from exc

    return wrapper


def _json_converter(o: Any) -> Any:
    if isinstance(o, datetime.datetime):
        return str(o)
    elif isinstance(o, datetime.timedelta):
        # e.g. maxPwdAge / lockoutDuration from get_password_policy /
        # get_domain_info: ldap3 decodes these AD "interval" attributes into
        # timedelta, which json.dumps cannot serialize on its own.
        return str(o)
    elif isinstance(o, (bytes, bytearray)):
        # Binary AD attributes (msDS-KeyCredentialLink, raw objectSid/
        # objectGUID when not decoded, ...) aren't representable as JSON
        # text; base64-encode rather than crashing on them.
        return base64.b64encode(bytes(o)).decode("ascii")
    elif isinstance(o, list):
        return ";".join(o)
    # Anything else is a programming error, not expected AD data: raise
    # instead of returning `o` unchanged, which would make json.dumps call
    # default() on the same unconvertible object forever and fail with a
    # confusing "Circular reference detected" instead of a clear TypeError.
    raise TypeError(f"Object of type {type(o).__name__} is not JSON serializable")


def _plain(obj: Any) -> Any:
    """Recursively turn ldap3 CaseInsensitiveDict (not a dict) into plain dicts."""
    if isinstance(obj, Mapping):
        return {str(k): _plain(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_plain(v) for v in obj]
    return obj


def _connect(domain: str | None, config_file: str | None) -> tuple[DomainConfig, ldap3.Connection]:
    config = load_domain_config(domain, config_file)
    conn = connect(config)
    return config, conn


def _pprint(
    ldapresult: LdapEntries | None, out_format: OutFormat = OutFormat.jsonl, sep: str = "\t"
) -> Any:
    if not ldapresult:
        return ldapresult
    elif out_format == OutFormat.json:
        # A single, valid JSON array containing every object.
        return json.dumps([dict(obj) for obj in ldapresult], default=_json_converter)
    else:
        result = ""
        for obj in ldapresult:
            if out_format == OutFormat.jsonl:
                # JSON Lines / NDJSON: one JSON object per line.
                result = result + json.dumps(dict(obj), default=_json_converter) + "\n"
            elif out_format == OutFormat.csv:
                sorted_obj = dict(sorted(obj.items()))
                new_values = [
                    "|".join(v) if isinstance(v, list) else str(v) for v in sorted_obj.values()
                ]
                result = result + sep.join(new_values) + "\n"
        return result


@app.command()
@_handle_errors
def change_password(user: str, domain: str | None = None, config_file: str | None = None):
    """Change a user's password (prompts interactively)."""
    config, conn = _connect(domain, config_file)

    old_password = getpass.getpass("Old password: ")
    new_password = getpass.getpass("New password: ")
    new_password_check = getpass.getpass("New password (check): ")
    if new_password != new_password_check:
        logging.error("Passwords do not match. Aborting.")
        raise typer.Exit(code=1)

    msad.change_password(conn, config.base, user, new_password, old_password)


@app.command()
@_handle_errors
def group_add_member(
    group: str, user: str, domain: str | None = None, config_file: str | None = None
):
    """Add the user to a group (using DN or sAMAccountName)."""
    config, conn = _connect(domain, config_file)
    result = msad.add_member(conn=conn, base=config.base, group=group, user=user)
    print(result)


@app.command()
@_handle_errors
def group_remove_member(
    group: str, user: str, domain: str | None = None, config_file: str | None = None
):
    """Remove the user from a group (using DN or sAMAccountName)."""
    config, conn = _connect(domain, config_file)
    result = msad.remove_member(conn=conn, base=config.base, group=group, user=user)
    print(result)


@app.command()
@_handle_errors
def group_members(
    group: str,
    nested: bool = False,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Extract the members of a group (direct, or nested with --nested)."""
    config, conn = _connect(domain, config_file)
    result = msad.group_members(
        conn, config.base, group, nested=nested, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def test_connection(
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Test connectivity and bind to the AD server. Exits non-zero on failure."""
    config = load_domain_config(domain, config_file)
    result = msad.check_connection(config)
    print(_pprint([result], out_format))
    if not result["ok"]:
        raise typer.Exit(1)


@app.command()
@_handle_errors
def whoami(
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Report the identity the connection is bound as (works with Kerberos too)."""
    _, conn = _connect(domain, config_file)
    result = msad.whoami(conn)
    print(_pprint([{"authzid": result}], out_format))


@app.command()
@_handle_errors
def rootdse(
    domain: str | None = None,
    config_file: str | None = None,
    attributes: list[str] | None = None,
):
    """Show the rootDSE of the DC answering this connection (functional levels, naming contexts)."""
    _, conn = _connect(domain, config_file)
    result = msad.get_rootdse_info(conn, attributes=attributes)
    print(json.dumps(_plain(result), default=_json_converter, indent=2))


@app.command()
@_handle_errors
def search(
    filter: str,
    base: str | None = None,
    scope: str = "subtree",
    limit: int = 2000,
    page_size: int | None = None,
    sort_by: str | None = None,
    reverse: bool = False,
    include_deleted: bool = False,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Search Active Directory with a raw LDAP filter.

    --scope is base, level or subtree. --sort-by orders the returned entries
    by an attribute. --include-deleted also returns deleted objects.
    """
    config, conn = _connect(domain, config_file)
    try:
        result = msad.search(
            conn,
            base or config.base,
            filter,
            limit=limit,
            attributes=attributes,
            scope=scope,
            page_size=page_size,
            sort_by=sort_by,
            reverse=reverse,
            include_deleted=include_deleted,
        )
    except ValueError as exc:
        logging.error(str(exc))
        raise typer.Exit(code=2) from exc
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def user_groups(
    user: str,
    nested: bool = False,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Extract the groups of a user (direct, or nested with --nested)."""
    config, conn = _connect(domain, config_file)
    result = msad.user_groups(conn, config.base, limit, user, nested=nested)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def user_search(
    name: str | None = None,
    surname: str | None = None,
    mail: str | None = None,
    sam: str | None = None,
    department: str | None = None,
    city: str | None = None,
    state: str | None = None,
    country: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find users by field (name/surname/mail/sam/department/city/state/country, all ANDed)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_users(
        conn,
        base or config.base,
        name=name,
        surname=surname,
        mail=mail,
        sam=sam,
        department=department,
        city=city,
        state=state,
        country=country,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def user_get(
    identifier: str,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single user by sAMAccountName, UPN, mail or cn (exact match)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_user(conn, config.base, identifier, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def group_search(
    string: str,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find groups by cn/name/sAMAccountName/displayName (supports * wildcards)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_groups(conn, base or config.base, string, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def group_get(
    identifier: str,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single group by sAMAccountName or cn (exact match)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_group(conn, config.base, identifier, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def get_by_dn(
    dn: str,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Fetch any entry directly by its DN (resolves manager / managedBy)."""
    _, conn = _connect(domain, config_file)
    result = msad.get_by_dn(conn, dn, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def computer_search(
    name: str | None = None,
    dns: str | None = None,
    os: str | None = None,
    exclude_domain_controllers: bool = False,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find computers by field (name/dns/os, all ANDed; values may contain *)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_computers(
        conn,
        base or config.base,
        name=name,
        dns=dns,
        os=os,
        exclude_domain_controllers=exclude_domain_controllers,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def computer_get(
    identifier: str,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single computer by sAMAccountName, cn or dNSHostName (exact match)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_computer(conn, config.base, identifier, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def ou_search(
    name: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find organizational units by name (matches ou; values may contain *)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_ous(conn, base or config.base, name=name, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def ou_get(
    identifier: str,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single OU by its ou name or full DN (exact match)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_ou(conn, config.base, identifier, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def ou_contents(
    ou_dn: str,
    object_class: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List the objects contained under an OU (optionally filtered by objectClass)."""
    _, conn = _connect(domain, config_file)
    result = msad.get_ou_contents(
        conn, ou_dn, object_class=object_class, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def empty_ous(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find organizational units with no nested sub-OU (hygiene check)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_empty_ous(conn, base or config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def inactive_users(
    days: int = 90,
    base: str | None = None,
    include_never: bool = False,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find enabled users whose last logon is older than --days (default 90)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_inactive_users(
        conn,
        base or config.base,
        days=days,
        include_never=include_never,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def stale_computers(
    days: int = 90,
    base: str | None = None,
    include_never: bool = False,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find computers whose last logon is older than --days (default 90)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_stale_computers(
        conn,
        base or config.base,
        days=days,
        include_never=include_never,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def computers_by_os(
    os: str,
    base: str | None = None,
    exclude_domain_controllers: bool = False,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find computers whose operatingSystem matches OS (supports * wildcards)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_computers_by_os(
        conn,
        base or config.base,
        os,
        exclude_domain_controllers=exclude_domain_controllers,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def disabled_computers(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find disabled computer accounts (ACCOUNTDISABLE UAC flag)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_disabled_computers(
        conn,
        base or config.base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def contact_search(
    string: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find contacts by cn/mail/displayName (supports * wildcards)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_contacts(
        conn, base or config.base, string, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def security_groups(
    scope: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find security-enabled groups, optionally by --scope (global/domain_local/universal)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_security_groups(
        conn, base or config.base, scope=scope, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def distribution_groups(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find distribution groups (complement of security_groups)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_distribution_groups(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def password_not_required(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find users with the PASSWD_NOTREQD UAC flag (account may have no password)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_password_not_required(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def kerberos_preauth_not_required(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find users not requiring Kerberos pre-auth (AS-REP roasting exposure)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_kerberos_preauth_not_required(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def not_delegated(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find accounts flagged sensitive-and-cannot-be-delegated."""
    config, conn = _connect(domain, config_file)
    result = msad.find_not_delegated(conn, base or config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def never_expiring_accounts(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find user accounts whose account (not password) never expires."""
    config, conn = _connect(domain, config_file)
    result = msad.find_never_expiring_accounts(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def expired_accounts(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find user accounts whose accountExpires date is in the past."""
    config, conn = _connect(domain, config_file)
    result = msad.find_expired_accounts(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def service_accounts(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find user accounts with a Service Principal Name (Kerberoasting exposure)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_service_accounts(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def admin_count_accounts(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find user accounts with adminCount=1 (current or stale protected-admin marker)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_admin_count_accounts(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def admin_count_groups(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find groups with adminCount=1 (current or stale protected-group marker)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_admin_count_groups(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def must_change_password(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find enabled users who must change their password at next logon."""
    config, conn = _connect(domain, config_file)
    result = msad.find_must_change_password(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def users_without_email(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Data-quality check: find user accounts with no mail attribute set."""
    config, conn = _connect(domain, config_file)
    result = msad.find_users_without_email(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def almost_locked_out(
    threshold: int = 4,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find enabled users close to the lockout threshold (badPwdCount)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_almost_locked_out(
        conn, base or config.base, threshold=threshold, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def credentials_in_description(
    keyword: list[str] | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find users whose description may contain a plaintext credential."""
    config, conn = _connect(domain, config_file)
    result = msad.find_credentials_in_description(
        conn, base or config.base, keywords=keyword, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def shadow_credentials(
    object_class: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find users/computers with a msDS-KeyCredentialLink (Shadow Credentials)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_shadow_credentials(
        conn, base or config.base, object_class=object_class, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def obsolete_os_computers(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find computers running a commonly-cited end-of-life Windows version."""
    config, conn = _connect(domain, config_file)
    result = msad.find_obsolete_os_computers(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def recently_modified(
    days: int = 7,
    object_class: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find objects changed in the last N days, optionally by --object-class."""
    config, conn = _connect(domain, config_file)
    result = msad.find_recently_modified(
        conn,
        base or config.base,
        days=days,
        object_class=object_class,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def recently_created(
    days: int = 7,
    object_class: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find objects created in the last N days, optionally by --object-class."""
    config, conn = _connect(domain, config_file)
    result = msad.find_recently_created(
        conn,
        base or config.base,
        days=days,
        object_class=object_class,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def domain_info(
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Read the domain object: security settings and metadata (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_domain_info(conn, config.base, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def password_policy(
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Read the default domain password policy (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_password_policy(conn, config.base)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def password_policy_violations(
    include_never_set: bool = True,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find users whose password violates the domain policy (expired/never set)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_password_policy_violations(
        conn,
        config.base,
        include_never_set=include_never_set,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def privileged_groups(
    with_members: bool = False,
    nested: bool = False,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Report on well-known privileged groups and their member counts (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_privileged_groups(conn, config.base, with_members=with_members, nested=nested)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def fsmo_roles(
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Report the owner of each of the five FSMO roles (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_fsmo_roles(conn, config.base, config_base=config_base)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def trusts(
    limit: int = 0,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List the domain's trust relationships (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_trusts(conn, config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def gpos(
    limit: int = 0,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List Group Policy Objects (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_gpos(conn, config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def gpo(
    identifier: str,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single GPO by its cn (GUID) or displayName (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_gpo(conn, config.base, identifier, attributes=attributes)
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def fine_grained_password_policies(
    limit: int = 0,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List fine-grained password policies (PSOs) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_fine_grained_password_policies(
        conn, config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def subnets(
    limit: int = 0,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List AD subnets (CIDR -> site) from the Configuration NC (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_subnets(
        conn,
        config.base,
        config_base=config_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def get_site(
    identifier: str,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single AD site by its cn (name) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_site(
        conn, config.base, identifier, config_base=config_base, attributes=attributes
    )
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def get_subnet(
    identifier: str,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Get a single AD subnet by its cn (CIDR, e.g. 10.20.0.0/16) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.get_subnet(
        conn, config.base, identifier, config_base=config_base, attributes=attributes
    )
    print(_pprint([result] if result else [], out_format))


@app.command()
@_handle_errors
def site_links(
    limit: int = 0,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List AD site links (inter-site replication topology) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_site_links(
        conn,
        config.base,
        config_base=config_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def servers(
    limit: int = 0,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List directory servers (DCs) from the Configuration NC, site-centric (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_servers(
        conn,
        config.base,
        config_base=config_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def replication_connections(
    limit: int = 0,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List the replication topology (nTDSConnection objects) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_replication_connections(
        conn, config.base, config_base=config_base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def replication_conflicts(
    limit: int = 0,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List replication-conflict (CNF:) objects (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_replication_conflicts(conn, config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def first_look(
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
):
    """One-call overview: domain, policy, FSMO, DCs, sites, trusts, replication (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.first_look(conn, config.base, config_base=config_base)
    print(json.dumps(_plain(result), default=_json_converter, indent=2))


@app.command()
@_handle_errors
def dns_zones(
    limit: int = 0,
    zone_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List AD-integrated DNS zones (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_dns_zones(
        conn,
        config.base,
        zone_base=zone_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def authorized_dhcp_servers(
    limit: int = 0,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List DHCP servers authorized in AD (authorization only, no scopes) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_authorized_dhcp_servers(
        conn,
        config.base,
        config_base=config_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def dns_records(
    zone: str,
    limit: int = 0,
    zone_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List DNS records of an AD-integrated zone (raw dnsRecord blobs) (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_dns_records(
        conn,
        config.base,
        zone,
        zone_base=zone_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(msad.decode_entries(result), out_format))


@app.command()
@_handle_errors
def dfs_namespaces(
    limit: int = 0,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List domain-based DFS namespace roots (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_dfs_namespaces(
        conn,
        config.base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def is_member(
    group: str,
    user: str,
    domain: str | None = None,
    config_file: str | None = None,
):
    """Check whether a user is a (nested) member of a group. Prints true/false."""
    config, conn = _connect(domain, config_file)
    result = msad.is_member(conn, config.base, group, user)
    print("true" if result else "false")


def _print_bool(result: bool | None) -> None:
    """Print a bool|None check result as true/false/not found."""
    if result is None:
        print("not found")
    else:
        print("true" if result else "false")


@app.command()
@_handle_errors
def is_disabled(user: str, domain: str | None = None, config_file: str | None = None):
    """Check whether a user account is disabled. Prints true/false/not found."""
    config, conn = _connect(domain, config_file)
    _print_bool(msad.is_disabled(conn, config.base, user))


@app.command()
@_handle_errors
def is_locked(user: str, domain: str | None = None, config_file: str | None = None):
    """Check whether a user account is locked. Prints true/false/not found."""
    config, conn = _connect(domain, config_file)
    _print_bool(msad.is_locked(conn, config.base, user))


@app.command()
@_handle_errors
def has_expired_password(
    user: str,
    max_age: int = 90,
    domain: str | None = None,
    config_file: str | None = None,
):
    """Check whether a user's password is expired. Prints true/false/not found."""
    config, conn = _connect(domain, config_file)
    _print_bool(msad.has_expired_password(conn, config.base, user, max_age=max_age))


@app.command()
@_handle_errors
def has_never_expires_password(
    user: str, domain: str | None = None, config_file: str | None = None
):
    """Check whether a user's password never expires. Prints true/false/not found."""
    config, conn = _connect(domain, config_file)
    _print_bool(msad.has_never_expires_password(conn, config.base, user))


@app.command()
@_handle_errors
def check_user(
    user: str,
    max_age: int = 90,
    group: list[str] | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Run all checks on a user (disabled, locked, password, memberships)."""
    config, conn = _connect(domain, config_file)
    result = list(msad.check_user(conn, config.base, user, max_age=max_age, groups=group))
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def disabled_users(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find disabled user accounts (ACCOUNTDISABLE UAC flag)."""
    config, conn = _connect(domain, config_file)
    result = msad.disabled_users(conn, base or config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def locked_users(
    base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find locked-out user accounts (lockoutTime >= 1)."""
    config, conn = _connect(domain, config_file)
    result = msad.locked_users(conn, base or config.base, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def never_expires_password(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find users whose password never expires (DONT_EXPIRE_PASSWORD UAC flag)."""
    config, conn = _connect(domain, config_file)
    result = msad.never_expires_password(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def domain_controllers(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List domain controllers (computer accounts with SERVER_TRUST_ACCOUNT)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_domain_controllers(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def empty_groups(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List groups with no direct members (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_empty_groups(conn, base or config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def sites(
    limit: int = 0,
    config_base: str | None = None,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """List AD sites from the Configuration NC (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.list_sites(
        conn,
        config.base,
        config_base=config_base,
        limit=limit,
        attributes=attributes,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def computer_os_summary(
    base: str | None = None,
    limit: int = 0,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
):
    """Count computer accounts grouped by operatingSystem (audit)."""
    config, conn = _connect(domain, config_file)
    result = msad.summarize_computer_os(conn, base or config.base, limit=limit)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def get_dn(entry: str, domain: str | None = None, config_file: str | None = None):
    """Resolve a sAMAccountName (or DN) to its distinguished name."""
    config, conn = _connect(domain, config_file)
    dn = msad.get_dn(conn, config.base, entry)
    if dn is None:
        print("not found")
        raise typer.Exit(code=1)
    print(dn)


@app.command()
@_handle_errors
def password_changed_in_days(
    user: str,
    max_age: int = 90,
    domain: str | None = None,
    config_file: str | None = None,
):
    """Check whether a user's password is older than --max-age days. Prints true/false/not found."""
    config, conn = _connect(domain, config_file)
    _print_bool(msad.password_changed_in_days(conn, config.base, user, max_age=max_age))


@app.command()
@_handle_errors
def unlock_user(user: str, domain: str | None = None, config_file: str | None = None):
    """Unlock a locked-out user account (resets lockoutTime to 0)."""
    config, conn = _connect(domain, config_file)
    print(msad.unlock_user(conn, config.base, user))


@app.command()
@_handle_errors
def unconstrained_delegation(
    include_domain_controllers: bool = False,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find accounts trusted for unconstrained delegation (DCs excluded by default)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_unconstrained_delegation(
        conn,
        base or config.base,
        limit=limit,
        attributes=attributes,
        include_domain_controllers=include_domain_controllers,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def constrained_delegation(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find accounts with constrained delegation (msDS-AllowedToDelegateTo)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_constrained_delegation(
        conn, base or config.base, limit=limit, attributes=attributes
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def rbcd(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find objects with resource-based constrained delegation configured."""
    config, conn = _connect(domain, config_file)
    result = msad.find_rbcd(conn, base or config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def computers_without_laps(
    include_domain_controllers: bool = False,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find enabled computers with no LAPS expiration time (not covered by LAPS)."""
    config, conn = _connect(domain, config_file)
    result = msad.find_computers_without_laps(
        conn,
        base or config.base,
        limit=limit,
        attributes=attributes,
        include_domain_controllers=include_domain_controllers,
    )
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def managed_service_accounts(
    kind: str | None = None,
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Find gMSA/sMSA accounts (--kind gmsa|msa; both by default)."""
    config, conn = _connect(domain, config_file)
    try:
        result = msad.find_managed_service_accounts(
            conn, base or config.base, kind=kind, limit=limit, attributes=attributes
        )
    except ValueError as exc:
        logging.error(str(exc))
        raise typer.Exit(code=2) from exc
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def sid_history(
    base: str | None = None,
    limit: int = 2000,
    domain: str | None = None,
    config_file: str | None = None,
    out_format: OutFormat = OutFormat.jsonl,
    attributes: list[str] | None = None,
):
    """Risk: find objects with a populated sIDHistory."""
    config, conn = _connect(domain, config_file)
    result = msad.find_sid_history(conn, base or config.base, limit=limit, attributes=attributes)
    print(_pprint(result, out_format))


@app.command()
@_handle_errors
def init(config_file: str | None = None, force: bool = False):
    """Create a sample config file in the user's home (~/.msad.toml).

    Does nothing (with a warning) if the file already exists, unless --force
    is given. Use --config-file to write to a different path.
    """
    path = Path(config_file) if config_file else DEFAULT_CONFIG_PATH

    if path.exists() and not force:
        logging.warning("Config file already exists, not overwriting: %s", path)
        logging.warning("Use --force to overwrite it.")
        return

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(SAMPLE_CONFIG, encoding="utf-8")
    except OSError as exc:
        logging.error("Could not write config file %s: %s", path, exc)
        raise typer.Exit(code=1) from exc

    action = "Overwrote" if force else "Created"
    print(f"{action} sample config: {path}")
    print("Edit it to set your domain(s), then run e.g. `msad user-get <name>`.")


if __name__ == "__main__":
    app()
