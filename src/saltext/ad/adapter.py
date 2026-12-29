"""Translate provider errors and operation results at the Salt boundary."""

from inspect import signature

from saltext.ad import engine


def _secret(get, path):
    # Salt 3008 masks pillar.get even inside execution modules.
    opts = {"unmask": True} if "unmask" in signature(get).parameters else {}
    value = get(path, None, **opts)
    fields = value.values() if isinstance(value, dict) else (value,)
    if "**********" in fields:
        raise engine.Invalid("Refusing masked pillar secret")
    return value


def call(salt, slug, spec, settings, ensure, test):
    try:
        return engine.execute(
            slug,
            spec,
            settings,
            ensure,
            test,
            lambda path: _secret(salt["pillar.get"], path),
        )
    except Exception as exc:
        from salt.exceptions import CommandExecutionError, SaltInvocationError

        if isinstance(exc, engine.Invalid):
            raise SaltInvocationError(str(exc)) from None
        if isinstance(exc, engine.Failure):
            raise CommandExecutionError(str(exc)) from None
        raise CommandExecutionError("AD provider or pillar lookup failed") from None


def state(salt, test, slug, name, settings, ensure):
    ret = dict(
        name=name, result=False, changes={}, comment="Invalid AD execution response"
    )
    try:
        if type(test) is not bool:
            return ret
        reply = salt[f"ad_{slug}.ensure"](settings=settings, ensure=ensure, test=test)
        if (
            not test
            and slug in ("domain", "domain_controller", "wait_for_domain")
            and isinstance(reply, dict)
            and set(reply)
            == {"result", "changes", "reboot_required", "reboot_requested"}
            and reply["result"] is False
            and reply["changes"] == {}
            and reply["reboot_required"] is True
            and type(reply["reboot_requested"]) is bool
        ):
            ret.update(
                reboot_required=True,
                reboot_requested=reply["reboot_requested"],
                comment="Reboot required; verify convergence after restart",
            )
            return ret
        if not isinstance(reply, dict) or set(reply) != {"result", "changes"}:
            return ret
        changes = reply["changes"]
        engine._check(dict(current=None, changes=changes))
        expected = None if test and changes else True
        if reply["result"] is not expected:
            return ret
        comment = "Already in desired state"
        if changes:
            comment = "AD changes planned" if test else "AD changes verified"
        ret.update(result=expected, changes=changes, comment=comment)
    except Exception as exc:
        ret["comment"] = "AD operation failed; check execution result before retrying"
        if isinstance(exc.__context__, (engine.Invalid, engine.Failure)):
            ret["comment"] = str(exc.__context__)
    return ret
