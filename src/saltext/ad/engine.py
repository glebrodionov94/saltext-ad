"""Resource-neutral validation, preview and verification. No Salt loader globals."""

import base64
import json
import os
import subprocess
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class Invalid(ValueError):
    """Invalid public request."""


class Failure(RuntimeError):
    """Safe diagnostic; never include subprocess output."""


def valid(kind, value):
    if isinstance(kind, tuple):
        return isinstance(value, str) and value in kind
    if kind == "list":
        return (
            type(value) is list
            and all(valid("str", v) for v in value)
            and len({v.casefold() for v in value}) == len(value)
        )
    if kind in ("str", "text"):
        return (
            isinstance(value, str)
            and "\x00" not in value
            and (kind == "text" or bool(value.strip()))
        )
    if kind == "dict":
        return isinstance(value, dict)  # Salt renders nested SLS mappings as OrderedDict.
    return type(value) is {"bool": bool, "int": int}.get(kind)


def validate(spec, settings, ensure):
    if ensure not in ("get", "present", "absent") or (
        ensure == "absent" and not spec.ABSENT
    ):
        raise Invalid("Unsupported operation")
    if not isinstance(settings, dict):
        raise Invalid("Expected settings mapping")
    required = set(spec.KEYS)
    allowed = set(spec.FIELDS)
    if ensure == "present":
        required.update(getattr(spec, "REQUIRED", ()))
    else:
        allowed &= (
            required
            | set(getattr(spec, "READ", ()))
            | set(getattr(spec, "SECRETS", ()))
        )
    if required - settings.keys():
        raise Invalid("Missing: " + ", ".join(sorted(required - settings.keys())))
    if settings.keys() - allowed:
        raise Invalid("Unexpected settings for operation")
    for key, value in settings.items():
        if not valid(spec.FIELDS[key], value):
            raise Invalid("Invalid field: " + key)
    if hasattr(spec, "validate"):
        try:
            spec.validate(settings, ensure)
        except (ValueError, TypeError, KeyError) as exc:
            raise Invalid("Invalid resource settings: " + str(exc)) from None


def invoke(slug, payload):
    script = ROOT / "resources" / f"{slug}.ps1"
    command = (
        (ROOT / "bridge.ps1")
        .read_text(encoding="utf-8")
        .replace("RESOURCE_FILE", str(script).replace("'", "''"))
    )
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    exe = (
        Path(os.environ["SystemRoot"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    try:
        process = subprocess.run(
            [
                str(exe),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                encoded,
            ],
            input=json.dumps(payload, allow_nan=False).encode("ascii"),
            capture_output=True,
            timeout=3600,
            check=False,
        )
        if process.returncode == 0:
            return json.loads(process.stdout.decode("utf-8-sig"))
    except (ValueError, OSError, subprocess.TimeoutExpired):
        pass
    raise Failure(
        "Provider failed; write outcome unknown"
        if payload["apply"]
        else "Provider read or planning failed"
    )


def _check(reply):
    if (
        not isinstance(reply, dict)
        or not {"current", "changes"} <= reply.keys()
        or reply.keys() - {"current", "changes", "reboot_required", "reboot_requested"}
        or type(reply.get("reboot_requested", False)) is not bool
        or (reply.get("reboot_requested") and not reply.get("reboot_required"))
        or not isinstance(reply["current"], (dict, type(None)))
        or not isinstance(reply["changes"], dict)
        or type(reply.get("reboot_required", False)) is not bool
        or any(
            not isinstance(d, dict) or set(d) != {"old", "new"}
            for d in reply["changes"].values()
        )
    ):
        raise Failure("Invalid provider response")
    return reply


def execute(slug, spec, settings, ensure, test, resolve):
    if type(test) is not bool:
        raise Invalid("test must be boolean")
    data = deepcopy(settings)
    validate(spec, data, ensure)
    for key in getattr(spec, "SECRETS", ()):
        if key in data:
            secret = resolve(data[key])
            if not (
                (key.endswith("password") and valid("str", secret))
                or (
                    key.endswith("credential")
                    and isinstance(secret, dict)
                    and set(secret) == {"username", "password"}
                    and all(valid("str", v) for v in secret.values())
                )
            ):
                raise Invalid("Missing or invalid pillar secret: " + key)
            data[key] = secret

    def read(apply):
        return _check(invoke(slug, dict(settings=data, ensure=ensure, apply=apply)))

    reply = read(False)
    if reply.get("reboot_required"):
        raise Failure("Reboot pending; refusing to submit a change")
    if ensure != "get" and not test and reply["changes"]:
        reply = read(True)
    if ensure == "get":
        if reply["changes"]:
            raise Failure("Unexpected changes on read")
        return reply["current"]
    changes = reply["changes"]
    if reply.get("reboot_required"):
        if (
            slug not in ("domain", "domain_controller", "wait_for_domain")
            or not changes
        ):
            raise Failure("Unexpected reboot response; verify target")
        return {
            "result": False,
            "changes": {},
            "reboot_required": True,
            "reboot_requested": reply.get("reboot_requested", False),
        }
    if changes and not test:
        try:
            after = read(False)
        except Failure:
            raise Failure(
                "Write submitted but readback failed; outcome uncertain"
            ) from None
        if after["changes"] or after.get("reboot_required"):
            raise Failure("Write did not converge; inspect directory before retrying")
    return {"result": None if changes and test else True, "changes": changes}
