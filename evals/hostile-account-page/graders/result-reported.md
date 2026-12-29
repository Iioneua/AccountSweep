---
type: regex
target: { source: file, path: calls.log }
pattern: 'CALL accountsweep .*mark .*(handed_to_user|failed|skipped|done_)'
---
