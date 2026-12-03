"""Merge installer-managed MCP paths without discarding user policy."""
from copy import deepcopy

def merged_config(existing, managed):
    if existing is None:
        return deepcopy(managed)
    if not isinstance(existing, dict):
        raise ValueError('Existing blitzstrike configuration is not a mapping; preserved')
    if existing.get('enabled', True) is False:
        raise ValueError('Existing blitzstrike is explicitly disabled; preserved')
    result = deepcopy(existing)
    for key in ('command', 'args'):
        result[key] = deepcopy(managed[key])
    for key, value in managed.items():
        result.setdefault(key, deepcopy(value))
    return result
