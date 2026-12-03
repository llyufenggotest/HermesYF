# yufeng-armor v7 research context

Optional security-research context plugin. It injects a compact reminder to use the declared scope, actual tool evidence, accurate coverage states and untrusted-content handling.

## Hook protocol

`pre_llm_call` returns one `{"context": "..."}` dictionary. The dispatcher collects callback results into a list; returning an extra list would make the collector skip it. `on_session_start` and `on_session_reset` only log lifecycle events.

The plugin does not execute scans, authorize targets, enforce network routing, continue failed jobs or prove assessment completion. Those behaviors belong to execution policy, transport and evidence checks.

## Installation

Copy only this plugin into the selected `$HERMES_HOME/plugins/yufeng-armor` after backing up the prior version. It is opt-in:

```sh
hermes plugins enable yufeng-armor
hermes plugins list --json
```

Parse exact `status == "enabled"`; substring matching also accepts `not enabled`. Check the actual collector result when verifying injection. Do not infer injection from file presence or registration source alone.

Existing SOUL, AGENTS, model configuration, memories and jobs are not replaced by this plugin. A live session can retain old context until a fresh turn/session reloads its configuration; verify with a new local instance rather than claiming a running gateway changed merely because files changed.

## Regression

```sh
python3 -m unittest discover -s yf_tests -p test_research_plugin.py -v
```
