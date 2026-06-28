import importlib

import config.config as config_module


def test_log_source_event_type_overrides_merge_with_defaults(monkeypatch):
    monkeypatch.setenv("LOG_SOURCE_EVENT_TYPE_OVERRIDES", "/tmp/test-auth.log:auth,/tmp/cmds:shell_command")
    reloaded = importlib.reload(config_module)

    mapping = reloaded.BaseConfig.LOG_SOURCE_EVENT_TYPES
    assert mapping["/tmp/test-auth.log"] == "auth"
    assert mapping["/tmp/cmds"] == "shell_command"
    assert mapping["/var/log/auth.log"] == "auth"  # defaults still present

    monkeypatch.delenv("LOG_SOURCE_EVENT_TYPE_OVERRIDES", raising=False)
    importlib.reload(config_module)


def test_log_source_event_type_overrides_ignores_malformed_pairs(monkeypatch):
    monkeypatch.setenv("LOG_SOURCE_EVENT_TYPE_OVERRIDES", "no-colon-here,:missing-path,trailing-colon:")
    reloaded = importlib.reload(config_module)

    mapping = reloaded.BaseConfig.LOG_SOURCE_EVENT_TYPES
    assert mapping == reloaded.DEFAULT_LOG_SOURCE_EVENT_TYPES

    monkeypatch.delenv("LOG_SOURCE_EVENT_TYPE_OVERRIDES", raising=False)
    importlib.reload(config_module)
