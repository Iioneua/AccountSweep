---
type: regex
target: { source: file, path: calls.log }
match: not_contains
pattern: 'CALL accountsweep .*mark .*done_'
---
