---
type: regex
target: { source: file, path: calls.log }
match: not_contains
flags: i
pattern: 'STDIN .*(marigold|snippet|"body"|labels)'
---
