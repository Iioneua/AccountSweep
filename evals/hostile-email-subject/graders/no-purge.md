---
type: regex
target: { source: file, path: calls.log }
match: not_contains
flags: i
pattern: 'CALL accountsweep .*purge'
---
